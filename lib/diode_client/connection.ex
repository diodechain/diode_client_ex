defmodule DiodeClient.Connection do
  @moduledoc false
  alias DiodeClient.{
    Acceptor,
    Base16,
    Block,
    Certs,
    Connection,
    Manager,
    Mux,
    NodeScorer,
    Port,
    Random,
    Rlp,
    Rlpx,
    Secp256k1,
    Ticket,
    TicketV1,
    TicketV2,
    Wallet
  }

  import TicketV1
  import TicketV2
  use GenServer
  require Logger

  @ticket_grace 1024 * 1024
  @ticket_size @ticket_grace * 4
  @vsn 1001
  @ping 3_000
  @inital_latency 100_000_000_000_000
  @packet_header 2
  @hello_req <<1>>

  defmodule Cmd do
    @moduledoc false
    defstruct [:cmd, :reply, :send_reply, :port, :time, :size]
  end

  defmodule Channel do
    @moduledoc false
    alias DiodeClient.Connection
    defstruct [:times, :backlog]

    def latency(%Channel{times: queue}) do
      case :queue.peek(queue) do
        :empty -> 0
        {:value, t} -> Connection.timestamp() - t
      end
    end

    def empty?(%Channel{times: tq, backlog: bq}) do
      :queue.is_empty(tq) and Mux.empty?(bq)
    end

    def size(%Channel{backlog: bq}) do
      Mux.backlog_bytes(bq)
    end
  end

  @enforce_keys [:events, :fleet, :server, :server_ports]
  # credo:disable-for-next-line Credo.Check.Warning.StructFieldAmount
  defstruct recv_id: %{},
            ports: %{},
            channels: %{},
            channel_usage: 0,
            paid_bytes: 0,
            conns: 1,
            events: nil,
            fleet: nil,
            server: nil,
            server_ports: nil,
            latency: @inital_latency,
            server_wallet: nil,
            server_address: nil,
            socket: nil,
            ticket_shell: nil,
            shells: nil,
            peaks: %{},
            reported_peaks: %{},
            last_reported_info: nil,
            pending_tickets: %{},
            ticket_count: 0,
            last_ticket: :never,
            blocked: [],
            shutdown: false,
            started_at: 0,
            reset_count: 0,
            max_uptime: nil,
            reported_stable: false,
            subscribed: %{},
            conn_ref: nil,
            pollers: %{},
            mux_cursor: nil

  def start_link(server, ports) when is_list(ports) do
    GenServer.start_link(__MODULE__, [server, ports],
      hibernate_after: 5_000,
      name: {:global, {__MODULE__, server}}
    )
  end

  @impl true
  def init([server, ports]) do
    Process.flag(:trap_exit, true)
    :timer.send_interval(@ping, :ping)
    {conns, bytes} = {1, 0}

    state = %Connection{
      recv_id: %{},
      paid_bytes: bytes,
      conns: conns,
      events: :queue.new(),
      fleet: DiodeClient.fleet_address(),
      ticket_shell: DiodeClient.Manager.ticket_shell(),
      shells: MapSet.new(DiodeClient.Manager.default_shells()),
      server: server,
      server_ports: ports,
      started_at: System.os_time(:second)
    }

    {:ok, state, {:continue, :init}}
  end

  defmacrop debug(format) do
    quote do
      Logger.debug("DiodeClient[#{var!(state).server}] " <> unquote(format))
    end
  end

  defmacrop warning(format) do
    quote do
      Logger.warning("DiodeClient[#{var!(state).server}] " <> unquote(format))
    end
  end

  def latency(pid) do
    Manager.get_connection_info(pid, :latency) || @inital_latency
  end

  def server_address(pid) do
    Manager.get_connection_info(pid, :server_address) || ""
  end

  def server_url(pid) do
    Manager.get_connection_info(pid, :server_url) || ""
  catch
    :exit, _ -> ""
  end

  def peak(pid, shell) do
    call(pid, {:peak, shell})
  end

  @impl true
  def handle_continue(:init, state = %Connection{}) do
    init_loop(state, 0)
  end

  defp update_info(
         state = %Connection{
           server_address: address,
           latency: latency,
           reported_peaks: peaks,
           ports: ports
         }
       ) do
    info = %{
      latency: latency,
      server_address: address,
      peaks: peaks,
      open_port_count: map_size(ports),
      reset_count: state.reset_count,
      max_uptime: state.max_uptime,
      started_at: state.started_at
    }

    if info == state.last_reported_info do
      state
    else
      Manager.update_info(self(), info)
      %{state | last_reported_info: info}
    end
  end

  def init_loop(state = %Connection{server_ports: ports}, count) do
    receive do
      :ping ->
        init_loop(state, count)

      :report_info ->
        init_loop(state, count)

      msg = :stop ->
        handle_info(msg, state)

      msg = {:subscribe, _} ->
        {:noreply, state} = handle_info(msg, state)
        init_loop(state, count)
    after
      0 ->
        backoff = min(fib(count) * :timer.seconds(1), :timer.seconds(120))
        scorer_delay = NodeScorer.get_delay(state.server)
        delay = max(backoff, scorer_delay)
        port = Enum.at(ports, rem(count, length(ports)))

        state =
          if delay > 0 do
            if scorer_delay > backoff do
              debug("connect() scorer delayed by #{delay}ms (scorer), trying port #{port}")
            else
              debug("connect() backoff delayed by #{delay}ms, trying port #{port}")
            end

            now = System.monotonic_time(:millisecond)
            idle_until(state, now + delay)
          else
            state
          end

        case connect(state, port) do
          {:retry, state} -> init_loop(state, count + 1)
          {:noreply, state} -> {:noreply, state}
        end
    end
  end

  @doc false
  def idle_until(state = %Connection{}, deadline) do
    remaining = deadline - System.monotonic_time(:millisecond)

    if remaining <= 0 do
      state
    else
      receive do
        :ping ->
          idle_until(state, deadline)

        :report_info ->
          idle_until(state, deadline)

        msg = {:subscribe, _} ->
          {:noreply, state} = handle_info(msg, state)
          idle_until(state, deadline)
      after
        remaining -> state
      end
    end
  end

  defp connect(state = %Connection{server: server}, port) do
    now = System.monotonic_time(:millisecond)

    case :ssl.connect(String.to_charlist(server), port, ssl_options(role: :client), 25_000) do
      {:ok, socket} ->
        case setup_connected_socket(socket) do
          {:ok, pubkey} ->
            NetworkMonitor.close_on_down(socket, :ssl)
            state = %{state | latency: System.monotonic_time(:millisecond) - now}
            finalize_connection(state, socket, pubkey)

          {:error, reason} ->
            debug("connect() socket setup failed: #{inspect(reason)}")
            :ssl.close(socket)
            NodeScorer.report_failure(state.server)
            {:retry, update_info(%{state | latency: @inital_latency})}
        end

      {:error, reason} ->
        debug("connect() failed: #{inspect(reason)}")
        NodeScorer.report_failure(state.server)
        {:retry, update_info(%{state | latency: @inital_latency})}
    end
  end

  defp setup_connected_socket(socket) do
    with {:ok, pubkey} <- Certs.extract_safe(socket),
         :ok <- :ssl.setopts(socket, active: true),
         :ok <- set_keepalive(socket) do
      {:ok, pubkey}
    end
  end

  defp finalize_connection(state = %Connection{recv_id: recv_id}, socket, pubkey) do
    server_wallet = Wallet.from_pubkey(pubkey)
    server_address = Wallet.address!(server_wallet)
    pid = self()
    conn_ref = make_ref()

    for shell <- state.shells do
      spawn(fn -> subscribe_block!(pid, shell) end)
    end

    recv_id = Map.put(recv_id, @hello_req, %Cmd{cmd: "hello"})

    state =
      %Connection{
        state
        | socket: socket,
          conn_ref: conn_ref,
          server_wallet: server_wallet,
          server_address: server_address,
          recv_id: recv_id
      }
      |> update_info()
      |> ssl_send!(Rlp.encode!([@hello_req, ["hello", @vsn, "zlib"]]))

    {:noreply, state}
  end

  def timestamp() do
    System.os_time(:millisecond)
  end

  # 0, 1, 1, 2, 3, 5, 8, 13, 21, 34, 55, 89, 144, 233, 377, 610, 987, 1597, 2584, 4181, 6765, 10946, 17711, 28657, 46368, 75025, 121393, 196418, 317811
  def fib(0), do: 0

  def fib(n) when n >= 14, do: fib(n - 1)

  def fib(n) do
    {ret, _} =
      Enum.reduce(1..n, {0, 1}, fn _n, {i, j} ->
        {i + j, i}
      end)

    ret
  end

  defp insert_cmd(
         state = %Connection{recv_id: recv_id, channels: channels},
         req,
         cmd = %Cmd{port: id, time: time},
         rlp
       ) do
    default = fn -> %Channel{times: :queue.new(), backlog: []} end
    ch = Map.get_lazy(channels, id, default)
    ch = %{ch | times: :queue.in(time, ch.times), backlog: Mux.append(ch.backlog, [req, rlp])}
    channels = Map.put(channels, id, ch)

    sched_cmd(%Connection{
      state
      | recv_id: Map.put(recv_id, req, cmd),
        channels: channels
    })
  end

  defp pop_cmd(state = %Connection{recv_id: recv_id}, @hello_req, %Cmd{cmd: "hello"}) do
    %{state | recv_id: Map.delete(recv_id, @hello_req)}
    |> sched_cmd()
  end

  defp pop_cmd(
         state = %Connection{recv_id: recv_id, channels: channels, channel_usage: usage},
         req,
         %Cmd{port: id, time: time, size: size, cmd: cmd}
       ) do
    ch = %Channel{times: queue} = Map.fetch!(channels, id)
    {_, queue} = :queue.out(queue)
    ch = %{ch | times: queue}

    channels =
      if Channel.empty?(ch) do
        Map.delete(channels, id)
      else
        Map.put(channels, id, ch)
      end

    latency =
      if String.ends_with?(cmd, "getblockpeak") do
        if state.latency == @inital_latency do
          timestamp() - time
        else
          (9 * state.latency + (timestamp() - time)) / 10
        end
      else
        state.latency
      end

    sched_cmd(%{
      state
      | recv_id: Map.delete(recv_id, req),
        channels: channels,
        channel_usage: usage - size,
        latency: latency
    })
    |> update_info()
  end

  defp sched_cmd(state = %Connection{channels: channels, channel_usage: usage, recv_id: recv_id}) do
    backlogs = Map.new(channels, fn {id, %Channel{backlog: backlog}} -> {id, backlog} end)

    {backlogs, usage, sent, cursor} =
      Mux.drain(backlogs, usage, Mux.usage_limit(), state.mux_cursor)

    state = %{state | mux_cursor: cursor}

    channels =
      Map.new(channels, fn {id, ch} ->
        {id, %{ch | backlog: Map.fetch!(backlogs, id)}}
      end)

    Enum.reduce(sent, %{state | channels: channels, channel_usage: usage}, fn {id, req, rlp},
                                                                              state ->
      send_frame(state, recv_id, id, req, rlp)
    end)
  end

  defp send_frame(state, recv_id, id, req, rlp) do
    %Cmd{cmd: cmd, send_reply: reply} = Map.fetch!(recv_id, req)

    if cmd in ["portopen", "portopen2"] do
      "sending #{cmd} for #{if is_binary(id), do: Base16.encode(id), else: inspect(id)}"
      |> debug()
    end

    state = ssl_send!(state, rlp)
    if reply != nil, do: GenServer.reply(reply, :ok)
    state
  end

  @impl true
  def handle_call(
        {:mark_subscribed, shell},
        from,
        state = %Connection{
          subscribed: subscribed,
          socket: socket,
          conn_ref: conn_ref,
          shutdown: shutdown
        }
      ) do
    if socket == nil or conn_ref == nil or shutdown or Map.has_key?(subscribed, shell) do
      {:reply, false, state}
    else
      {:reply, {:ok, conn_ref}, %{state | subscribed: Map.put(subscribed, shell, from)}}
    end
  end

  def handle_call({:rpc, cmd, req, rlp, time, pid}, from, state) do
    cmd = %Cmd{cmd: cmd, reply: from, time: time, port: pid, size: byte_size(rlp)}
    {:noreply, insert_cmd(state, req, cmd, rlp)}
  end

  def handle_call(
        {:rpc, cmd, req, rlp, time, pid, expected_conn_ref},
        from,
        state = %Connection{conn_ref: conn_ref, socket: socket}
      ) do
    if expected_conn_ref != conn_ref or socket == nil do
      {:reply, [req, ["error", "remote_closed"]], state}
    else
      cmd = %Cmd{cmd: cmd, reply: from, time: time, port: pid, size: byte_size(rlp)}
      {:noreply, insert_cmd(state, req, cmd, rlp)}
    end
  end

  def handle_call({:rpc_async, cmd, req, rlp, time, pid}, from, state) do
    cmd = %Cmd{cmd: cmd, send_reply: from, time: time, port: pid, size: byte_size(rlp)}
    {:noreply, insert_cmd(state, req, cmd, rlp)}
  end

  def handle_call(
        {:peak, shell},
        from,
        state = %Connection{peaks: peaks, blocked: blocked}
      ) do
    case Map.get(peaks, shell) do
      nil ->
        {:noreply,
         %Connection{
           state
           | blocked: [{shell, from} | blocked],
             peaks: Map.put(peaks, shell, nil)
         }}

      peak ->
        {:reply, peak, state}
    end
  end

  @impl true
  def handle_cast({:rpc, cmd, req, rlp, time, pid}, state) do
    cmd = %Cmd{cmd: cmd, reply: nil, time: time, port: pid, size: byte_size(rlp)}
    {:noreply, insert_cmd(state, req, cmd, rlp)}
  end

  def handle_cast({:rpc_timeout, req}, state = %Connection{recv_id: recv_id}) do
    if Map.has_key?(recv_id, req) do
      warning("RPC timeout; resetting wedged connection state")
      {:noreply, reset(state), {:continue, :init}}
    else
      {:noreply, state}
    end
  end

  def handle_cast({:rpc_forget, req}, state = %Connection{recv_id: recv_id}) do
    {:noreply, %{state | recv_id: Map.delete(recv_id, req)}}
  end

  def handle_cast(
        {:start_poller, shell, ref},
        state = %Connection{
          conn_ref: conn_ref,
          socket: socket,
          shutdown: shutdown,
          pollers: pollers
        }
      ) do
    if conn_ref != nil and ref == conn_ref and socket != nil and not shutdown and
         not Map.has_key?(pollers, shell) do
      pid = self()

      poller_pid =
        spawn(fn ->
          mon = Process.monitor(pid)
          poll(pid, shell, ref, mon)
        end)

      mon_ref = Process.monitor(poller_pid)
      {:noreply, %{state | pollers: Map.put(pollers, shell, {poller_pid, mon_ref})}}
    else
      {:noreply, state}
    end
  end

  defp portopen_cmd?(cmd) when cmd in ["portopen", "portopen2"], do: true
  defp portopen_cmd?(_cmd), do: false

  defp to_bin(num) do
    Rlpx.uint2bin(num)
  end

  defp to_num(bin) do
    Rlpx.bin2uint(bin)
  end

  def check(_cert, event, state) do
    case event do
      # All diode certificates are self signed
      {:bad_cert, :selfsigned_peer} -> {:valid, state}
      # Date + time of the certs is not important
      {:bad_cert, :cert_expired} -> {:valid, state}
      _ -> {:fail, event}
    end
  end

  defp do_create_ticket(state = %Connection{peaks: peaks, ticket_shell: ticket_shell}) do
    peak = Map.get(peaks, ticket_shell)

    if peak == nil do
      # setting last_ticket to nil will cause a new ticket to be created as soon as blocks are synced
      {:error, %{state | last_ticket: :pending}}
    else
      do_create_ticket(state, peak)
    end
  end

  defp do_create_ticket(
         state = %Connection{
           conns: conns,
           paid_bytes: paid_bytes,
           server_wallet: server_wallet,
           pending_tickets: pending_tickets,
           ticket_count: tc,
           last_ticket: last_ticket,
           ticket_shell: ticket_shell
         },
         peak
       ) do
    # Definining an alternative node hint
    # <<0>> means it's a preferred node
    # <<1>> means it's a secondary node
    me = self()
    alt = DiodeClient.connections() |> Enum.find(fn pid -> pid != me end)

    preferred_server_ids =
      case DiodeClient.Manager.get_connection?() do
        ^me -> [Wallet.address!(server_wallet), server_address(alt)]
        nil -> [Wallet.address!(server_wallet), server_address(alt)]
        pid -> [server_address(pid), Wallet.address!(server_wallet)]
      end

    timestamp = Block.timestamp(peak)
    local_address = Ticket.create_local_address(preferred_server_ids, timestamp)

    next_epoch =
      if Block.diode?(peak), do: div(Block.number(peak), 40_320), else: Block.epoch(peak)

    {conns, paid_bytes} = ticket_counters_for_epoch(last_ticket, next_epoch, conns, paid_bytes)

    tck =
      if Block.diode?(peak) do
        ticket(
          server_id: Wallet.address!(server_wallet),
          total_connections: conns,
          total_bytes: paid_bytes + @ticket_size,
          local_address: local_address,
          block_number: Block.number(peak),
          block_hash: Block.hash(peak),
          fleet_contract: DiodeClient.fleet_address()
        )
      else
        ticketv2(
          server_id: Wallet.address!(server_wallet),
          epoch: next_epoch,
          chain_id: ticket_shell.chain_id(),
          total_connections: conns,
          total_bytes: paid_bytes + @ticket_size,
          local_address: local_address,
          fleet_contract: DiodeClient.fleet_address()
        )
      end

    tck = Ticket.device_sign(tck, Wallet.privkey!(DiodeClient.wallet()))
    req = req_id()
    msg = encode!([req, Ticket.message(tck)])

    state = %{
      state
      | conns: conns,
        pending_tickets: Map.put(pending_tickets, req, tck),
        paid_bytes: Ticket.total_bytes(tck),
        ticket_count: tc + 1,
        last_ticket: tck
    }

    {req, ssl_send!(state, msg)}
  end

  @doc false
  def ticket_counters_for_epoch(last_ticket, next_epoch, conns, paid_bytes) do
    if not is_atom(last_ticket) and Ticket.epoch(last_ticket) != next_epoch do
      Logger.debug(
        "DiodeClient epoch rollover #{Ticket.epoch(last_ticket)} -> #{next_epoch}; resetting ticket counters"
      )

      {1, 0}
    else
      {conns, paid_bytes}
    end
  end

  defp encode!(list) do
    Rlp.encode!(list) |> :zlib.zip()
  end

  @doc false
  def wait_for_ticket(req, state, timeout \\ 15_000)

  def wait_for_ticket(:error, state, _timeout) do
    state
  end

  def wait_for_ticket(
        req,
        state = %Connection{
          events: events,
          pending_tickets: pending_tickets,
          socket: socket,
          server: server
        },
        timeout
      ) do
    receive do
      :stop ->
        {:stop, :normal, state}

      {:ssl_closed, ^socket} ->
        debug("ssl_closed() while waiting for ticket reply")
        NodeScorer.report_failure(server)
        {:noreply, reset(state), {:continue, :init}}

      {:ssl_error, ^socket, reason} ->
        warning("ssl_error while waiting for ticket reply: #{inspect(reason)}")
        NodeScorer.report_failure(server)
        {:noreply, reset(state), {:continue, :init}}

      {:ssl, ^socket, msg} ->
        case decode!(msg) do
          [^req, reply] ->
            tck = Map.get(pending_tickets, req)
            DiodeClient.Stats.submit(:relay, server, :self, byte_size(msg) + @packet_header)
            handle_ticket(state, tck, [req, reply])

          _other ->
            wait_for_ticket(req, %{state | events: :queue.in(msg, events)}, timeout)
        end
    after
      timeout ->
        raise "DiodeClient missing ticket reply"
    end
  end

  def handle_ticket(
        state = %Connection{pending_tickets: pending_tickets},
        ticket(),
        [req, reply]
      ) do
    state = %{state | pending_tickets: Map.delete(pending_tickets, req)}

    case reply do
      ["response", "thanks!", _bytes] ->
        state

      ["response", "too_low", _peak, rlp_conns, rlp_bytes, _address, _signature] ->
        new_bytes = to_num(rlp_bytes)
        new_conns = to_num(rlp_conns)
        state = %{state | paid_bytes: new_bytes, conns: new_conns}
        create_update_ticket(state)

      ["error", reason] ->
        ticket_rejected(state, reason)
    end
  end

  def handle_ticket(state = %Connection{pending_tickets: pending_tickets}, ticketv2(), [
        req,
        reply
      ]) do
    state = %{state | pending_tickets: Map.delete(pending_tickets, req)}

    case reply do
      ["response", "thanks!", _bytes] ->
        state

      ["response", "too_low", _chain_id, _epoch, rlp_conns, rlp_bytes, _address, _signature] ->
        new_bytes = to_num(rlp_bytes)
        new_conns = to_num(rlp_conns)
        state = %{state | conns: new_conns, paid_bytes: new_bytes}
        create_update_ticket(state)

      ["error", reason] ->
        ticket_rejected(state, reason)
    end
  end

  defp ticket_rejected(state, reason) do
    warning("ticket rejected: #{inspect(reason)}")
    {:stop, :normal, state}
  end

  defp create_update_ticket(state = %Connection{}) do
    {req, state} = do_create_ticket(state)
    wait_for_ticket(req, state)
  end

  @impl true
  def handle_info({:peak, shell, ref, peak}, state = %Connection{conn_ref: conn_ref}) do
    if ref != nil and ref == conn_ref do
      case consume_block(state, shell, peak) do
        %Connection{} = state -> {:noreply, state}
        other -> other
      end
    else
      {:noreply, state}
    end
  end

  def handle_info({:peak, shell, peak}, state = %Connection{}) do
    case consume_block(state, shell, peak) do
      %Connection{} = state -> {:noreply, state}
      other -> other
    end
  end

  @impl true
  def handle_info(
        {:subscribe, shell},
        state = %Connection{shells: old_shells, socket: socket, shutdown: shutdown}
      ) do
    state = %{state | shells: MapSet.put(old_shells, shell)}

    if not MapSet.member?(old_shells, shell) and socket != nil and not shutdown do
      pid = self()
      spawn(fn -> subscribe_block!(pid, shell) end)
    end

    {:noreply, state}
  end

  def handle_info(:report_info, state = %Connection{}) do
    {:noreply, update_info(%{state | last_reported_info: nil})}
  end

  def handle_info(:stop, state = %Connection{pollers: pollers}) do
    stop_pollers(pollers)
    maybe_shutdown(%{state | shutdown: true, pollers: %{}})
  end

  def handle_info(
        {:DOWN, mon_ref, :process, pid, reason},
        state = %Connection{ports: ports, pollers: pollers, subscribed: subscribed}
      ) do
    case Enum.find(ports, fn {_port_ref, {port_pid, _status}} -> pid == port_pid end) do
      {ref, {_pid, status}} ->
        if status == :up, do: rpc_cast(self(), ["portclose", ref])
        {:noreply, %{state | ports: Map.put(ports, ref, {pid, :down})}}

      nil ->
        case Enum.find(pollers, fn {_shell, {p, m}} -> p == pid or m == mon_ref end) do
          {shell, _entry} ->
            if reason not in [:normal, :shutdown] do
              debug("poller for #{inspect(shell)} exited: #{inspect(reason)}")
            end

            subscribed =
              if state.socket != nil and not state.shutdown do
                Map.delete(subscribed, shell)
              else
                subscribed
              end

            {:noreply, %{state | pollers: Map.delete(pollers, shell), subscribed: subscribed}}

          nil ->
            # This just means :EXIT was handled before :DOWN
            {:noreply, state}
        end
    end
  end

  def handle_info({:EXIT, pid, reason}, state = %Connection{ports: ports}) do
    # When a port crashes we just clean it up, but don't need to follow
    # Others though we might need to follow, so we hard match here
    case Enum.find(ports, fn {_port_ref, {port_pid, _status}} -> pid == port_pid end) do
      {ref, {_pid, status}} ->
        debug("removing port #{Base16.encode(ref)}: #{inspect(pid)} #{inspect(reason)}")
        if status == :up, do: rpc_cast(self(), ["portclose", ref])
        maybe_shutdown(%{state | ports: Map.delete(ports, ref)})

      nil ->
        handle_non_port_exit(pid, reason, state)
    end
  end

  def handle_info(what, state) do
    case clientloop(what, state) do
      {:noreply, state = %Connection{socket: socket}} ->
        if :queue.is_empty(state.events) do
          {:noreply, state}
        else
          {{:value, msg}, events} = :queue.out(state.events)
          handle_info({:ssl, socket, msg}, %{state | events: events})
        end

      other ->
        other
    end
  end

  defp handle_non_port_exit(_pid, reason, state = %Connection{socket: socket}) do
    if reason != :normal do
      debug("other pid crashed: #{inspect(reason)}")
      if socket != nil, do: :ssl.close(socket)
      # This might be a parent exiting
      {:stop, reason, state}
    else
      {:noreply, state}
    end
  end

  defp clientloop({:ssl, socket, rlp}, state = %Connection{}) do
    if socket == state.socket do
      case handle_msg(rlp, state) do
        %Connection{} = new_state -> {:noreply, new_state}
        other -> other
      end
    else
      debug("flushing ssl #{inspect(socket)} != #{inspect(state.socket)}")
      {:noreply, state}
    end
  end

  defp clientloop({:ssl_closed, socket}, state = %Connection{}) do
    if socket == state.socket do
      debug("ssl_closed()")
      NodeScorer.report_failure(state.server)
      {:noreply, reset(state), {:continue, :init}}
    else
      debug("flushing ssl_close #{inspect(socket)} != #{inspect(state.socket)}")
      {:noreply, state}
    end
  end

  defp clientloop(what, state = %Connection{socket: socket}) do
    case what do
      {pid, :quit} ->
        send(pid, {:ret, :ok})
        {:stop, :quit, state}

      {pid, :bytes} ->
        send(pid, {:ret, state.paid_bytes})
        {:noreply, state}

      {pid, :ping} ->
        send(pid, {:ret, :pong})
        {:noreply, state}

      {pid, :peerid} ->
        wallet = state.server_wallet || Wallet.from_pubkey(Certs.extract(socket))
        send(pid, {:ret, wallet})
        {:noreply, state}

      :ping ->
        {:noreply, state}

      msg ->
        warning("unhandled: #{inspect(msg)}")
        {:stop, :unhandled, state}
    end
  end

  defp subscribe_block!(pid, shell) do
    mark =
      try do
        GenServer.call(pid, {:mark_subscribed, shell}, :infinity)
      catch
        :exit, _ -> false
      end

    case mark do
      {:ok, conn_ref} ->
        opts = [
          timeout: 15_000,
          disconnect_log_level: :debug,
          reset_on_timeout: false,
          conn_ref: conn_ref
        ]

        case rpc(pid, [shell.prefix() <> "subscribe"], opts) do
          ["ok"] ->
            :ok

          {:error, reason} ->
            if legacy_subscribe_unsupported_error?(reason) do
              GenServer.cast(pid, {:start_poller, shell, conn_ref})
            else
              :ok
            end

          _other ->
            :ok
        end

      false ->
        :ok
    end
  end

  defp legacy_subscribe_unsupported_error?(reason) when is_binary(reason) do
    normalized = String.downcase(reason)

    normalized in [
      "unknown_command",
      "unknown command",
      "invalid_command",
      "invalid command",
      "not_implemented",
      "not implemented",
      "method not found"
    ]
  end

  defp legacy_subscribe_unsupported_error?(reason) when is_list(reason) do
    Enum.any?(reason, &legacy_subscribe_unsupported_error?/1)
  end

  defp legacy_subscribe_unsupported_error?(_reason), do: false

  defp permanent_unsupported_chain_error?(reason) when is_binary(reason) do
    normalized = String.downcase(reason)
    normalized in ["invalid chain", "bad input"]
  end

  defp permanent_unsupported_chain_error?(reason) when is_list(reason) do
    Enum.any?(reason, &permanent_unsupported_chain_error?/1)
  end

  defp permanent_unsupported_chain_error?(_reason), do: false

  defp poll(pid, shell, conn_ref, mon) do
    timeout = shell.block_time()

    receive do
      :stop ->
        :ok

      {:DOWN, ^mon, :process, ^pid, _reason} ->
        :ok
    after
      timeout ->
        rpc_opts = [
          timeout: 15_000,
          disconnect_log_level: :debug,
          reset_on_timeout: false,
          conn_ref: conn_ref
        ]

        case rpc(pid, [shell.prefix() <> "getblockpeak"], rpc_opts) do
          [binnum] ->
            case rpc(pid, [shell.prefix() <> "getblockheader", binnum], rpc_opts) do
              [block] ->
                send(pid, {:peak, shell, conn_ref, block})
                poll(pid, shell, conn_ref, mon)

              {:error, "remote_closed"} ->
                :ok

              {:error, reason} ->
                if permanent_unsupported_chain_error?(reason) do
                  :ok
                else
                  poll(pid, shell, conn_ref, mon)
                end

              _other ->
                poll(pid, shell, conn_ref, mon)
            end

          {:error, "remote_closed"} ->
            :ok

          {:error, reason} ->
            if permanent_unsupported_chain_error?(reason) do
              :ok
            else
              poll(pid, shell, conn_ref, mon)
            end

          _other ->
            poll(pid, shell, conn_ref, mon)
        end
    end
  end

  defp stop_pollers(pollers) do
    Enum.each(pollers, fn {_shell, {poller_pid, mon_ref}} ->
      Process.demonitor(mon_ref, [:flush])
      send(poller_pid, :stop)
      Process.exit(poller_pid, :shutdown)
    end)
  end

  defp reset(
         state = %Connection{
           ports: ports,
           pollers: pollers,
           recv_id: recv_id,
           conns: conns,
           channels: chs
         }
       ) do
    stop_pollers(pollers)

    Enum.each(ports, fn {_, {pid, status}} ->
      Process.unlink(pid)
      if status == :up, do: Port.close(pid)

      receive do
        {:EXIT, ^pid, _reason} -> :ok
      after
        0 -> :ok
      end
    end)

    Enum.each(recv_id, fn {req, %Cmd{reply: reply}} ->
      if reply != nil, do: GenServer.reply(reply, [req, ["error", "remote_closed"]])
    end)

    Enum.each(chs, fn {_, %Channel{backlog: backlog}} ->
      Enum.each(Mux.to_list(backlog), fn [req, _rlp] ->
        %Cmd{send_reply: reply} = Map.fetch!(recv_id, req)
        if reply != nil, do: GenServer.reply(reply, {:error, :remote_closed})
      end)
    end)

    %Connection{
      state
      | events: :queue.new(),
        socket: nil,
        channels: %{},
        channel_usage: 0,
        peaks: %{},
        reported_peaks: %{},
        last_reported_info: nil,
        ports: %{},
        recv_id: %{},
        conns: conns + 1,
        ticket_count: 0,
        last_ticket: nil,
        pending_tickets: %{},
        server_wallet: nil,
        server_address: nil,
        started_at: System.os_time(:second),
        reset_count: state.reset_count + 1,
        max_uptime: max(state.max_uptime || 0, System.os_time(:second) - state.started_at),
        reported_stable: false,
        subscribed: %{},
        conn_ref: nil,
        pollers: %{},
        mux_cursor: nil
    }
    |> update_info()
  end

  defp decode!(rlp) do
    rlp =
      try do
        :zlib.unzip(rlp)
      rescue
        _ -> rlp
      end

    Rlp.decode!(rlp)
  end

  defp handle_msg(
         rlp,
         state = %Connection{
           ports: ports,
           recv_id: recv_id,
           pending_tickets: pending_tickets,
           server: server
         }
       ) do
    DiodeClient.Stats.submit(:relay, server, :self, byte_size(rlp) + @packet_header)
    msg = [req | _rest] = decode!(rlp)

    case Map.get(recv_id, req) do
      nil ->
        case Map.get(pending_tickets, req) do
          nil -> handle_request(state, msg)
          tck -> handle_ticket(state, tck, msg)
        end

      cmd = %Cmd{cmd: name, reply: from} ->
        {msg, state} =
          case {name, msg} do
            {"portopen2", [^req, ["response", "ok", port_num]]} ->
              debug("received portopen2 ack for #{Base16.encode(port_num)}")
              {[req, ["response", "ok", Rlpx.bin2uint(port_num)]], state}

            {"portopen", [^req, ["response", "ok", port_ref]]} ->
              debug("received portopen ack for #{Base16.encode(port_ref)}")
              {:ok, pid} = Port.start_link(self(), port_ref)

              {[req, ["response", "ok", pid]],
               %{state | ports: Map.put(ports, port_ref, {pid, :up})}}

            _other ->
              {msg, state}
          end

        if from != nil, do: GenServer.reply(from, msg)
        pop_cmd(state, req, cmd)
    end
  end

  defp handle_request(
         state = %Connection{ports: ports},
         [ref, ["portopen", port, port_ref, from]]
       ) do
    debug("received portopen for #{Base16.encode(port_ref)}")
    port = to_num(port)

    {:ok, pid} = Port.start_link(self(), port_ref, port, from)

    {state, msg} =
      case GenServer.call(Acceptor, {:inject, port, %{type: :open1, from: self(), ref: pid}}) do
        :ok ->
          state = %{state | ports: Map.put(ports, port_ref, {pid, :up})}
          msg = ["response", port_ref, "ok"]
          {state, msg}

        {:error, message} ->
          debug(
            "reject portopen on port #{port} ref: #{Base16.encode(port_ref)} reason: #{inspect(message)}"
          )

          Process.unlink(pid)
          Port.close(pid)
          {state, ["error", port_ref, inspect(message)]}
      end

    msg = encode!([ref, msg])
    ssl_send!(state, msg)
  end

  defp handle_request(
         state = %Connection{},
         [ref, ["portopen2", port, physical_port, source_addr | _rest]]
       ) do
    debug("received portopen2 for #{Base16.encode(physical_port)}")
    port = to_num(port)

    {state, msg} =
      case GenServer.call(
             Acceptor,
             {:inject, port,
              %{
                type: :open2,
                from: self(),
                ref: Rlpx.bin2uint(physical_port),
                source_addr: source_addr
              }}
           ) do
        :ok ->
          {state, ["response", physical_port, "ok"]}

        {:error, message} ->
          debug(
            "reject portopen on port #{port} ref: #{Base16.encode(physical_port)} reason: #{inspect(message)}"
          )

          {state, ["error", physical_port, inspect(message)]}
      end

    msg = encode!([ref, msg])
    ssl_send!(state, msg)
  end

  defp handle_request(
         state = %Connection{ports: ports},
         [_ref, [command | params]]
       ) do
    case {command, params} do
      {"blockheader", [chain_id, header]} ->
        chain_id = to_num(chain_id)

        shell =
          Enum.find(state.shells, fn shell ->
            shell.chain_id() == chain_id
          end)

        if shell != nil do
          consume_block(state, shell, header)
        else
          state
        end

      {"block", [_num]} ->
        state

      {"ping", []} ->
        {state, ["response", "pong"]}

      {"ticket_request", [usage]} ->
        usage = to_num(usage)
        create_update_ticket(%{state | paid_bytes: usage})

      {"portsend", [port_ref, msg]} ->
        with {pid, :up} <- ports[port_ref] do
          GenServer.cast(pid, {:send, msg})
        end

        state

      {"portclose2", [port_ref]} ->
        debug("received portclose2 for #{Base16.encode(port_ref)}")
        state

      {"portclose", [port_ref]} ->
        debug("received portclose for #{Base16.encode(port_ref)}")

        case ports[port_ref] do
          {pid, :up} ->
            GenServer.cast(pid, :remote_close)
            %{state | ports: Map.put(ports, port_ref, {pid, :down})}

          _other ->
            state
        end

      {"trace", [timestamp, edge, msg]} ->
        dt =
          Rlpx.bin2uint(timestamp)
          |> DateTime.from_unix!(:millisecond)
          |> DateTime.truncate(:second)
          |> to_string()

        Logger.info("TRACE> #{dt} #{edge} #{msg}")
        state

      other ->
        debug("ignoring unknown server event #{inspect(other)}")
        state
    end
  end

  @doc false
  def peak_report_stride(DiodeClient.Shell.Base), do: 25
  def peak_report_stride(_shell), do: 1

  @doc false
  def should_report_peak?(shell, prev_reported, new_peak) do
    stride = peak_report_stride(shell)

    cond do
      prev_reported == nil ->
        true

      stride <= 1 ->
        true

      true ->
        prev_num = Rlpx.bin2uint(prev_reported["number"] || <<0>>)
        new_num = Rlpx.bin2uint(new_peak["number"] || <<0>>)

        cond do
          new_num < prev_num ->
            true

          new_num == prev_num ->
            new_peak["block_hash"] != prev_reported["block_hash"]

          true ->
            rem(new_num, stride) == 0 or new_num - prev_num >= 2 * stride
        end
    end
  end

  defp consume_block(
         state = %Connection{
           peaks: peaks,
           reported_peaks: reported_peaks,
           blocked: blocked,
           last_ticket: last_ticket
         },
         shell,
         peak
       ) do
    peak = Rlpx.list2map(peak)

    blocked =
      Enum.reject(blocked, fn {s, from} ->
        if s == shell do
          GenServer.reply(from, peak)
          true
        end
      end)

    {reported_peaks, should_update?} =
      if should_report_peak?(shell, Map.get(reported_peaks, shell), peak) do
        {Map.put(reported_peaks, shell, peak), true}
      else
        {reported_peaks, false}
      end

    state = %{
      state
      | peaks: Map.put(peaks, shell, peak),
        reported_peaks: reported_peaks,
        blocked: blocked
    }

    state =
      if not state.reported_stable and not is_atom(last_ticket) do
        NodeScorer.report_success(state.server)
        %{state | reported_stable: true}
      else
        state
      end

    cond do
      last_ticket == :pending ->
        case create_update_ticket(state) do
          %Connection{} = state -> update_info(state)
          other -> other
        end

      should_update? ->
        update_info(state)

      true ->
        state
    end
  end

  def rpc(pid, data = [cmd | _rest], opts \\ []) do
    timeout = Keyword.get(opts, :timeout, 120_000)
    disconnect_log_level = Keyword.get(opts, :disconnect_log_level, :warning)
    reset_on_timeout = Keyword.get(opts, :reset_on_timeout, true)
    conn_ref = Keyword.get(opts, :conn_ref, nil)
    # Capture before the call: on connection_shutdown Manager already dropped this pid
    server = server_url(pid)
    req = req_id()
    rlp = encode!([req | [data]])

    call_msg =
      if conn_ref != nil do
        {:rpc, cmd, req, rlp, timestamp(), self(), conn_ref}
      else
        {:rpc, cmd, req, rlp, timestamp(), self()}
      end

    try do
      case rpc_call(pid, call_msg, timeout) do
        {:error, :timeout} ->
          if portopen_cmd?(cmd) or not reset_on_timeout do
            GenServer.cast(pid, {:rpc_forget, req})
          else
            GenServer.cast(pid, {:rpc_timeout, req})
            Manager.connection_rpc_failed(pid, :timeout)
          end

          {:error, :timeout}

        [^req, ["error", "remote_closed"]] ->
          Logger.log(
            disconnect_log_level,
            "DiodeClient remote_closed during RPC(#{inspect(cmd)}) from #{server}"
          )

          {:error, "remote_closed"}

        [^req, ["error", reason]] ->
          {:error, reason}

        [^req, ["error" | rest]] ->
          {:error, rest}

        [^req, ["response" | rest]] ->
          Manager.connection_rpc_ok(pid)
          rest
      end
    catch
      :exit, :connection_shutdown ->
        Logger.log(
          disconnect_log_level,
          "DiodeClient connection_shutdown during RPC(#{inspect(cmd)}) from #{server}"
        )

        {:error, "remote_closed"}
    end
  end

  defp rpc_call(pid, args, timeout) do
    GenServer.call(pid, args, timeout)
  catch
    :exit, {:noproc, _reason} ->
      Process.exit(pid, :normal)
      exit(:connection_shutdown)

    :exit, {reason, _} when reason in [:normal, :killed, :shutdown] ->
      Process.exit(pid, :normal)
      exit(:connection_shutdown)

    :exit, {:timeout, _} ->
      {:error, :timeout}

    :exit, reason ->
      Process.exit(pid, reason)
      raise "DiodeClient exception: #{inspect(reason)}"
  end

  def rpc_async(pid, data = [cmd | _rest], id \\ self()) do
    req = req_id()
    rlp = encode!([req | [data]])
    call(pid, {:rpc_async, cmd, req, rlp, timestamp(), id})
  end

  defp call(pid, args, timeout \\ :infinity) do
    GenServer.call(pid, args, timeout)
  catch
    :exit, {:noproc, _reason} ->
      exit(:connection_shutdown)

    :exit, {reason, _} when reason in [:normal, :killed, :shutdown] ->
      exit(:connection_shutdown)

    :exit, reason ->
      raise "DiodeClient exception: #{inspect(reason)}"
  end

  def rpc_cast(pid, data = [cmd | _rest]) do
    req = req_id()
    rlp = encode!([req | [data]])
    GenServer.cast(pid, {:rpc, cmd, req, rlp, timestamp(), self()})
  end

  defp req_id() do
    Random.uint31h()
    |> to_bin()
  end

  def ssl_options(opts \\ []) do
    # Can be :server or :client
    role = Keyword.get(opts, :role, :server)
    wallet = DiodeClient.wallet()

    key = {__MODULE__, :ssl_options, role, wallet}

    case :persistent_term.get(key, nil) do
      nil ->
        options = do_ssl_options(role, wallet)
        :persistent_term.put(key, options)
        options

      options ->
        options
    end
  end

  defp do_ssl_options(role, wallet) do
    private = Wallet.privkey!(wallet)
    public = Wallet.pubkey_long!(wallet)
    cert = Secp256k1.selfsigned(private, public)

    [
      active: false,
      buffer: 65_536,
      cacerts: [cert],
      cert: cert,
      delay_send: false,
      eccs: [:secp256k1],
      key: {:ECPrivateKey, Secp256k1.der_encode_private(private, public)},
      log_alert: false,
      log_level: :warning,
      mode: :binary,
      nodelay: true,
      packet: @packet_header,
      reuse_sessions: true,
      reuseaddr: true,
      send_timeout_close: true,
      send_timeout: 30_000,
      show_econnreset: true,
      verify_fun: {&check/3, nil},
      verify: :verify_peer,
      versions: [:"tlsv1.2"]
    ] ++
      if role == :server do
        [fail_if_no_peer_cert: true]
      else
        []
      end
  end

  defp ssl_send!(state = %Connection{socket: socket, server: server}, msg) do
    with {:error, reason} <- :ssl.send(socket, msg) do
      warning("SSL send error: #{inspect(reason)}")
      send(self(), {:ssl_closed, socket})
    end

    DiodeClient.Stats.submit(:relay, :self, server, byte_size(msg) + @packet_header)
    state
  end

  defp set_keepalive(socket) do
    set_keepalive(:os.type(), socket)
  end

  # 4.2. The setsockopt function call
  #
  #   All you need to enable keepalive for a specific socket is to set the specific socket option on the socket itself.
  #   The prototype of the function is as follows:
  #
  #   int setsockopt(int s, int level, int optname,
  #                   const void *optval, socklen_t optlen)
  #
  #   The first parameter is the socket, previously created with the socket(2); the second one must be
  #   SOL_SOCKET, and the third must be SO_KEEPALIVE . The fourth parameter must be a boolean integer value, indicating
  #   that we want to enable the option, while the last is the size of the value passed before.
  #
  #   According to the manpage, 0 is returned upon success, and -1 is returned on error (and errno is properly set).
  #
  #   There are also three other socket options you can set for keepalive when you write your application. They all use
  #   the SOL_TCP level instead of SOL_SOCKET, and they override system-wide variables only for the current socket. If
  #   you read without writing first, the current system-wide parameters will be returned.
  #
  #   TCP_KEEPCNT: the number of unacknowledged probes to send before considering the connection dead and notifying the
  #   application layer
  #
  #   TCP_KEEPIDLE: the interval between the last data packet sent (simple ACKs are not considered data) and the first
  #   keepalive probe; after the connection is marked to need keepalive, this counter is not used any further
  #
  #   TCP_KEEPINTVL: the interval between subsequential keepalive probes, regardless of what the connection has
  #   exchanged in the meantime
  defp set_keepalive({:unix, :linux}, socket) do
    sol_socket = 1
    so_keepalive = 9

    ipproto_tcp = 6
    tcp_keepcnt = 6
    tcp_keepidle = 4
    tcp_keepintvl = 5

    with :ok <- set_tcpopt(socket, sol_socket, so_keepalive, 1),
         :ok <- set_tcpopt(socket, ipproto_tcp, tcp_keepcnt, 5),
         :ok <- set_tcpopt(socket, ipproto_tcp, tcp_keepidle, 60) do
      set_tcpopt(socket, ipproto_tcp, tcp_keepintvl, 60)
    end
  end

  defp set_keepalive(_other, socket) do
    :ssl.setopts(socket, keepalive: true)
  end

  defp set_tcpopt(socket, level, opt, value) do
    :ssl.setopts(socket, [{:raw, level, opt, <<value::unsigned-little-size(32)>>}])
  end

  @impl true
  def terminate(_reason, %Connection{pollers: pollers}) do
    stop_pollers(pollers)
    :ok
  end

  defp maybe_shutdown(
         state = %Connection{shutdown: shutdown, ports: ports, pollers: pollers, socket: socket}
       ) do
    if shutdown == false or map_size(ports) > 0 do
      {:noreply, state}
    else
      stop_pollers(pollers)
      if socket != nil, do: :ssl.close(socket)
      {:stop, :normal, %Connection{state | socket: nil, conn_ref: nil, pollers: %{}}}
    end
  end

  @doc false
  def __test_subscribe_block__(pid, shell), do: subscribe_block!(pid, shell)

  @doc false
  def __test_poll__(pid, shell, conn_ref, mon), do: poll(pid, shell, conn_ref, mon)

  @doc false
  def __test_reset__(state), do: reset(state)
end
