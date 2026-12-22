defmodule DiodeClient.Port do
  @moduledoc false
  alias DiodeClient.{
    Acceptor,
    Control,
    Port,
    PortRelayCache,
    Certs,
    Connection,
    Wallet,
    Manager,
    Shell,
    Ticket
  }

  use GenServer
  require Logger

  defstruct [:conn, :peer, :portnum, :port_ref, :opts, :controlling_process, :queue]

  def start_link(conn, port_ref, portnum \\ nil, peer \\ nil) do
    case GenServer.start_link(__MODULE__, [conn, port_ref, portnum, peer], hibernate_after: 5_000) do
      {:ok, pid} ->
        Process.monitor(pid)
        {:ok, pid}

      other ->
        other
    end
  end

  @impl true
  def init([conn, port_ref, portnum, peer]) do
    {:ok,
     %Port{
       conn: conn,
       peer: peer,
       portnum: portnum,
       port_ref: port_ref,
       opts: %{
         mode: :binary,
         active: false,
         packet: :raw,
         packet_size: 0,
         header: 0
       },
       controlling_process: nil,
       queue: :queue.new()
     }}
  end

  defp transport_option(pid, opts \\ []) do
    {:ok, {:undefined, remote}} = peername(pid)

    Connection.ssl_options(opts)
    |> Keyword.put(:packet, :raw)
    |> Keyword.put(:cb_info, {Port, Port.Msg, Port.Closed, Port.Error})
    |> Keyword.put(:verify_fun, {&check_remote/3, Wallet.from_address(remote)})
  end

  def update_peer_port(pid, peer, portnum) do
    GenServer.call(pid, {:update_peer_port, peer, portnum})
  end

  def setopts(pid, opts) do
    GenServer.call(pid, {:setopts, opts})
  end

  def getopts(pid, opts) do
    {:ok, GenServer.call(pid, {:getopts, opts})}
  end

  def peername(pid) do
    {:ok, GenServer.call(pid, :peername)}
  end

  def sockname(_pid) do
    {:ok, {:undefined, :none}}
    # {:ok, GenServer.call(pid, :sockname)}
  end

  def port(pid) do
    {:ok, GenServer.call(pid, :portnum)}
  end

  def shutdown(_pid, :write) do
    :ok
  end

  def shutdown(pid, _mode) do
    close(pid)
  end

  def close(%Port.Relay{url: url, port: port}) do
    Enum.find(DiodeClient.Manager.connection_map(), fn {_, info} ->
      info.server_url == url
    end)
    |> case do
      {conn, _relay} -> Connection.rpc_cast(conn, ["portclose", port])
      nil -> :ok
    end

    :ok
  end

  def close(listener = %Acceptor.Listener{}) do
    Acceptor.close(listener)
  end

  def close(pid) when is_pid(pid) do
    # Profiler.print_stacktrace()
    GenServer.cast(pid, :stop)
  end

  def close(ssl) when is_tuple(ssl) do
    # IO.inspect(Process.info(self()))
    # Profiler.print_stacktrace()
    :ssl.close(ssl)
  end

  def peer(pid) when is_pid(pid) do
    {:ok, {:undefined, peer}} = peername(pid)
    peer
  end

  def peer(%Port.Relay{source_addr: source_addr}) do
    source_addr
  end

  def peer(ssl) when is_tuple(ssl) do
    Wallet.from_pubkey(Certs.extract(ssl)) |> Wallet.address!()
  end

  def controlling_process(pid, cpid) do
    GenServer.call(pid, {:controlling_process, cpid})
  end

  @impl true
  def handle_info({:DOWN, ref, :process, pid, reason}, state = %Port{controlling_process: cpid}) do
    if cpid == {pid, ref} do
      Logger.debug("closing port because cpid shuts down for #{inspect(reason)}")
      {:stop, :normal, state}
    else
      {:noreply, state}
    end
  end

  def handle_info(:stop, state) do
    {:stop, :normal, state}
  end

  @impl true
  def handle_cast(:remote_close, state = %Port{controlling_process: cp}) do
    with {pid, _mon} <- cp do
      spawn(fn -> notify_close_signal(pid) end)
    end

    # avoiding dangling process
    Process.send_after(self(), :stop, 60_000)
    {:noreply, %Port{state | controlling_process: nil}}
  end

  def handle_cast(:stop, state) do
    {:stop, :normal, state}
  end

  def handle_cast({:send, msg}, state = %Port{queue: queue, peer: peer}) do
    DiodeClient.Stats.submit(:peer, peer, :self, byte_size(msg))

    state =
      %Port{state | queue: :queue.in(msg, queue)}
      |> flush()

    {:noreply, state}
  end

  # There is a bug in some erlang:ssl module implementations where the
  # "close" signal when coming too early will be ignored. Hence
  # we're sending it potentially multiple times until the message is received.
  defp notify_close_signal(pid) do
    msg = {Port.Closed, self()}

    Enum.reduce_while([1, 10, 100, 100, 1000, 5000], 0, fn delay, acc ->
      Kernel.send(pid, msg)
      Process.sleep(delay)

      if Process.alive?(pid) do
        {:cont, acc + 1}
      else
        {:halt, acc}
      end
    end)
  end

  @impl true
  def handle_call({:controlling_process, new_pid}, _, state = %Port{controlling_process: cp}) do
    with {_pid, mon} <- cp do
      Process.demonitor(mon, [:flush])
    end

    new_cp =
      if new_pid != nil do
        {new_pid, Process.monitor(new_pid)}
      end

    {:reply, :ok, %Port{state | controlling_process: new_cp}}
  end

  def handle_call({:update_peer_port, peer, portnum}, _, state) do
    {:reply, :ok, %{state | peer: peer, portnum: portnum}}
  end

  def handle_call({:setopts, new_opts}, _, state = %Port{opts: opts}) do
    opts =
      Enum.reduce(new_opts, opts, fn {key, value}, opts ->
        Map.put(opts, key, value)
      end)

    {:reply, :ok, flush(%Port{state | opts: opts})}
  end

  def handle_call({:send_out, msg}, _, state = %Port{port_ref: port_ref, conn: conn, peer: peer}) do
    Connection.rpc_async(conn, ["portsend", port_ref, msg], port_ref)
    DiodeClient.Stats.submit(:peer, :self, peer, byte_size(msg))
    {:reply, :ok, state}
  end

  def handle_call(cmd, _, state = %Port{peer: peer}) do
    ret =
      case cmd do
        {:getopts, opts} -> Enum.map(opts, fn opt -> {opt, Map.get(state.opts, opt)} end)
        :sockname -> {:undefined, :none}
        :peername -> {:undefined, peer}
        :portnum -> 0
      end

    {:reply, ret, state}
  end

  @packet_limit 65_000
  def send(pid, msg) do
    msg = :erlang.iolist_to_binary(msg)

    if byte_size(msg) > @packet_limit do
      rest = binary_part(msg, @packet_limit, byte_size(msg) - @packet_limit)
      msg = binary_part(msg, 0, @packet_limit)

      case Port.send(pid, msg) do
        :ok -> Port.send(pid, rest)
        err -> err
      end
    else
      try do
        GenServer.call(pid, {:send_out, msg}, :infinity)
      catch
        :exit, msg -> {:error, msg}
      end
    end
  end

  def chunk_size() do
    131_071
  end

  def sendfile(socket, filename, offset, bytes)
      when is_list(filename) or is_atom(filename) or is_binary(filename) do
    case :file.open(filename, [:read, :raw, :binary]) do
      {:ok, raw_file} ->
        if offset != 0 do
          {:ok, _} = :file.position(raw_file, {:bof, offset})
        end

        try do
          sendfile_loop(socket, raw_file, bytes, 0, chunk_size())
        after
          :ok = :file.close(raw_file)
        end

      {:error, _reason} = error ->
        error
    end
  end

  def sendfile(socket, raw_file, offset, bytes) do
    initial =
      case :file.position(raw_file, {:cur, 0}) do
        {:ok, ^offset} ->
          offset

        {:ok, initial} ->
          {:ok, _} = :file.position(raw_file, {:bof, offset})
          initial
      end

    case sendfile_loop(socket, raw_file, bytes, 0, chunk_size()) do
      {:ok, _sent} = ret ->
        {:ok, _} = :file.position(raw_file, {:bof, initial})
        ret

      {:error, _reason} = error ->
        error
    end
  end

  defp sendfile_loop(_socket, _raw_file, sent, sent, _chunk_size) when sent != 0 do
    # All requested data has been read and sent, return number of bytes sent.
    {:ok, sent}
  end

  defp sendfile_loop(socket, raw_file, bytes, sent, chunk_size) do
    case :file.read(raw_file, read_size(bytes, sent, chunk_size)) do
      {:ok, io_data} ->
        case __MODULE__.send(socket, io_data) do
          :ok ->
            sent2 = :erlang.iolist_size(io_data) + sent
            sendfile_loop(socket, raw_file, bytes, sent2, chunk_size)

          {:error, _reason} = error ->
            error
        end

      :eof ->
        {:ok, sent}

      {:error, _reason} = error ->
        error
    end
  end

  defp read_size(0, _sent, chunk_size) do
    chunk_size
  end

  defp read_size(bytes, sent, chunk_size) do
    Kernel.min(bytes - sent, chunk_size)
  end

  @impl true
  def terminate(reason, %Port{controlling_process: cp}) do
    Logger.debug("Port.terminate(#{inspect(reason)}, #{inspect(cp)})")

    with {pid, _mon} <- cp do
      Kernel.send(pid, {Port.Closed, self()})
    end
  end

  @tls_timeout 60_000
  # @dialyzer {:nowarn_function, tls_connect: 1}
  @spec tls_connect(any()) :: {:ok, any()} | {:error, any()}
  def tls_connect(pid, timeout \\ @tls_timeout) do
    opts = transport_option(pid, role: :client)
    apply(:ssl, :connect, [pid, opts, max(timeout, 1)])
  end

  def tls_handshake(pid) do
    opts = transport_option(pid)
    :ssl.handshake(pid, opts, @tls_timeout)
  end

  def check_remote(cert, event, remote) do
    case event do
      {:bad_cert, :selfsigned_peer} ->
        actual = Wallet.from_pubkey(Certs.id_from_der(cert))

        if Wallet.equal?(remote, actual) do
          {:valid, remote}
        else
          {:fail, event}
        end

      _ ->
        {:fail, event}
    end
  end

  def monitor(ssl) do
    case ssl_to_port_pid(ssl) do
      nil -> :ok
      port -> Process.monitor(port)
    end
  end

  def is_direct_connection(ssl) do
    if is_tuple(ssl) do
      ssl_to_port_pid(ssl) == nil
    else
      false
    end
  end

  def ssl_to_port_pid({:sslsocket, {Port, port, _type, _xtra}, _pids}) when is_pid(port), do: port
  def ssl_to_port_pid(ssl) when is_tuple(ssl), do: nil

  defp flush(state = %Port{controlling_process: cp, queue: queue, opts: opts}) do
    active = opts[:active]

    if :queue.is_empty(queue) or active == false or active == 0 do
      state
    else
      {{:value, msg}, queue} = :queue.out(queue)

      with {pid, _mon} <- cp do
        Kernel.send(pid, {Port.Msg, self(), msg})

        if active == 1 do
          Kernel.send(pid, {Port.Msg_passive, self()})
        end
      end

      active =
        case active do
          true -> true
          n when n > 1 -> n - 1
          _other -> false
        end

      %Port{state | opts: %{opts | active: active}, queue: queue}
      |> flush()
    end
  end

  def connect(destination, port, options \\ [], timeout \\ 120_000)
      when is_integer(port) and is_list(options) do
    destination =
      if is_list(destination) do
        List.to_string(destination)
      else
        destination
      end

    addr =
      case destination do
        <<_::binary-size(20)>> ->
          destination

        <<"0x", _::binary-size(40)>> ->
          DiodeClient.Base16.decode(destination)
      end

    connect_address(addr, port, options, timeout)
  end

  def connect_address(destination, port, options \\ [], timeout \\ 120_000)
      when is_list(options) and is_integer(port) do
    timeout = Keyword.get(options, :timeout, timeout)

    if timeout <= 0 do
      {:error, :timeout}
    else
      deadline = System.monotonic_time(:millisecond) + timeout
      access = access(options)
      local = Keyword.get(options, :local, true)
      only_local? = Keyword.get(options, :only_local, false) or local == :always

      cond do
        only_local? ->
          if access == "rw" do
            Control.resolve_local(destination, port, remaining(deadline)) ||
              {:error, "local connection not found"}
          else
            {:error, "only 'rw' access is supported for direct connections"}
          end

        local == true and access == "rw" ->
          local_ms = min(div(timeout, 2), remaining(deadline))

          Control.resolve_local(destination, port, local_ms) ||
            do_connect(destination, port, options, deadline)

        true ->
          do_connect(destination, port, options, deadline)
      end
    end
  end

  def direct_connect(address, port, role, timeout \\ 5_000)

  def direct_connect(address, port, :client, timeout) do
    with {:ok, ssl} <-
           :ssl.connect(~c'#{address}', port, Connection.ssl_options(role: :client), timeout) do
      NetworkMonitor.close_on_down(ssl, :ssl)
      :ssl.controlling_process(ssl, self())
      :ssl.setopts(ssl, packet: :raw)
      {:ok, ssl}
    end
  end

  def direct_connect(address, port, :server, timeout) do
    with {:ok, tcp} <- :gen_tcp.connect(~c'#{address}', port, [:binary, active: false], timeout),
         {:ok, ssl} <- :ssl.handshake(tcp, Connection.ssl_options(role: :server), timeout) do
      NetworkMonitor.close_on_down(ssl, :ssl)
      :ssl.controlling_process(ssl, self())
      :ssl.setopts(ssl, packet: :raw)
      {:ok, ssl}
    end
  end

  defp do_connect(destination, port, options, deadline) do
    conns = server_candidates(destination, options)
    do_connect(conns, destination, port, options, deadline)
  end

  @relay_cache_ttl_ms 5 * 60 * 1_000
  @relay_cache_max_entries 1_000

  defp server_candidates(destination, options) do
    case Shell.get_object(destination) do
      nil ->
        []

      ticket ->
        preferred_ids = Ticket.preferred_server_ids(ticket)
        Enum.each(preferred_ids, fn addr -> Manager.add_connection_address(addr) end)

        conns =
          Manager.connected_connections()
          |> Enum.sort_by(fn {_, %{latency: latency}} -> latency end)

        {preferred, rest} =
          Enum.split_with(conns, fn {_, %{server_address: addr}} ->
            addr in preferred_ids
          end)

        {seeds, rest} = Enum.split_with(rest, fn {_, %{type: type}} -> type == :seed end)

        ordered =
          if portopen2?(options) do
            seeds
          else
            preferred ++ seeds ++ rest
          end

        ordered = prioritize_cached_relay(ordered, destination, options)

        Enum.take(ordered, Keyword.get(options, :limit, 6))
    end
  end

  @doc false
  def prioritize_cached_relay(ordered, destination, options) do
    case cached_relay_addr(destination, options) do
      nil ->
        ordered

      cached_addr ->
        case Enum.split_with(ordered, fn {_, %{server_address: addr}} ->
               addr == cached_addr
             end) do
          {[], _} -> ordered
          {cached, others} -> cached ++ others
        end
    end
  end

  defp relay_cache_key(destination, options), do: {destination, portopen2?(options)}

  @doc false
  def cached_relay_addr(destination, options \\ []) do
    if :ets.whereis(PortRelayCache) != :undefined do
      case :ets.lookup(PortRelayCache, relay_cache_key(destination, options)) do
        [{_key, {addr, ts}}] when is_integer(ts) ->
          if System.monotonic_time(:millisecond) - ts <= @relay_cache_ttl_ms do
            addr
          end

        _ ->
          nil
      end
    end
  end

  @doc false
  def put_cached_relay(destination, options, server_address) when is_binary(server_address) do
    if :ets.whereis(PortRelayCache) != :undefined do
      key = relay_cache_key(destination, options)

      if :ets.info(PortRelayCache, :size) >= @relay_cache_max_entries and
           :ets.lookup(PortRelayCache, key) == [] do
        :ets.delete_all_objects(PortRelayCache)
      end

      :ets.insert(PortRelayCache, {key, {server_address, System.monotonic_time(:millisecond)}})
    end

    :ok
  end

  def put_cached_relay(_destination, _options, _server_address), do: :ok

  @doc false
  def evict_cached_relay_if_match(destination, options, server_address)
      when is_binary(server_address) do
    if :ets.whereis(PortRelayCache) != :undefined do
      :ets.match_delete(
        PortRelayCache,
        {relay_cache_key(destination, options), {server_address, :_}}
      )
    end

    :ok
  end

  def evict_cached_relay_if_match(_destination, _options, _server_address), do: :ok

  defp cache_connect_result(ok = {:ok, _}, destination, options, server_address) do
    put_cached_relay(destination, options, server_address)
    ok
  end

  defp cache_connect_result(err = {:error, _}, destination, options, server_address) do
    evict_cached_relay_if_match(destination, options, server_address)
    err
  end

  defp portopen2?(options) do
    String.contains?(access(options), "2")
  end

  defp access(options) do
    Keyword.get(options, :access, "rw")
  end

  defp do_connect([{pid, info} | conns], destination, port, options, deadline) do
    left = remaining(deadline)

    if left <= 0 do
      {:error, :timeout}
    else
      cmd =
        if portopen2?(options) do
          "portopen2"
        else
          "portopen"
        end

      try do
        Connection.rpc(pid, [cmd, destination, port, access(options)], timeout: left)
      rescue
        e in RuntimeError ->
          {:error, e.message}
      catch
        :exit, reason ->
          {:error, reason}
      end
      |> case do
        ["ok", port_num] when is_integer(port_num) ->
          address = Connection.server_url(pid)

          if Keyword.get(options, :print?, false) do
            put_cached_relay(destination, options, info.server_address)
            {:ok, %Port.Relay{url: address, port: port_num, source_addr: destination}}
          else
            direct_connect(address, port_num, :client, remaining(deadline))
            |> cache_connect_result(destination, options, info.server_address)
          end

        ["ok", pid] ->
          update_peer_port(pid, destination, port)

          tls_connect(pid, remaining(deadline))
          |> cache_connect_result(destination, options, info.server_address)

        {:error, :timeout} ->
          evict_cached_relay_if_match(destination, options, info.server_address)
          {:error, :timeout}

        {:error, reason} ->
          evict_cached_relay_if_match(destination, options, info.server_address)

          "failed to connect to #{inspect(DiodeClient.Base16.encode(destination))}:#{port} (#{inspect(reason)})"
          |> Logger.debug()

          if is_binary(reason) and String.contains?(reason, "access_denied") do
            {:error, "access_denied"}
          else
            do_connect(conns, destination, port, options, deadline)
          end
      end
    end
  end

  defp do_connect([], _destination, _port, _options, _deadline) do
    {:error, "not found"}
  end

  defp remaining(deadline) do
    max(0, deadline - System.monotonic_time(:millisecond))
  end

  defdelegate listen(portnum, opts \\ []), to: DiodeClient.Acceptor
  defdelegate accept(portnum, timeout \\ :infinity), to: DiodeClient.Acceptor
end
