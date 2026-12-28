defmodule DiodeClient.ConnectionRpcTest do
  @moduledoc """
  Unit tests for Connection.rpc disconnect handling and Shell.rpc_retriable.

  Uses stub GenServers that speak the Connection RPC reply protocol so we can
  kill a "connection" process without a live relay.
  """
  use ExUnit.Case, async: true
  @moduletag timeout: 5_000

  alias DiodeClient.{Connection, Shell}
  import DiodeClient.TicketV2

  defmodule StubConn do
    @moduledoc false
    use GenServer

    # Unlinked so Process.exit(..., :kill) does not take down the test process.
    def start(opts), do: GenServer.start(__MODULE__, opts)

    @impl true
    def init(opts), do: {:ok, Map.new(opts)}

    @impl true
    def handle_call({:rpc, _cmd, _req, _rlp, _time, _pid}, _from, state = %{die: true}) do
      {:stop, :normal, state}
    end

    def handle_call({:rpc, _cmd, req, _rlp, _time, _pid}, _from, state = %{reply: rest}) do
      {:reply, [req, ["response" | List.wrap(rest)]], state}
    end

    def handle_call({:rpc, _cmd, req, _rlp, _time, _pid}, _from, state = %{error: reason}) do
      {:reply, [req, ["error", reason]], state}
    end

    def handle_call({:rpc, _cmd, _req, _rlp, _time, _pid}, from, state = %{hang: true}) do
      if notify = state[:notify], do: send(notify, :rpc_accepted)
      {:noreply, Map.put(state, :from, from)}
    end
  end

  describe "Connection.rpc on dead connection" do
    test "returns remote_closed when connection process is already gone (noproc)" do
      {:ok, pid} = Agent.start(fn -> :ok end)
      ref = Process.monitor(pid)
      Process.exit(pid, :kill)
      assert_receive {:DOWN, ^ref, :process, ^pid, :killed}

      assert Connection.rpc(pid, ["getblockpeak"]) == {:error, "remote_closed"}
    end

    test "returns remote_closed when connection stops during the call (normal)" do
      {:ok, pid} = StubConn.start(die: true)
      assert Connection.rpc(pid, ["getblockpeak"]) == {:error, "remote_closed"}
    end

    test "returns remote_closed when connection is killed mid-call" do
      {:ok, pid} = StubConn.start(hang: true, notify: self())
      parent = self()

      spawn(fn ->
        send(parent, {:rpc_result, Connection.rpc(pid, ["getblockpeak"])})
      end)

      assert_receive :rpc_accepted, 1_000

      ref = Process.monitor(pid)
      Process.exit(pid, :kill)
      assert_receive {:DOWN, ^ref, :process, ^pid, :killed}
      assert_receive {:rpc_result, {:error, "remote_closed"}}, 1_000
    end

    test "returns remote_closed when connection reports remote_closed" do
      {:ok, pid} = StubConn.start(error: "remote_closed")
      assert Connection.rpc(pid, ["getblockpeak"]) == {:error, "remote_closed"}
    end

    test "returns successful response from live stub" do
      {:ok, pid} = StubConn.start(reply: ["ok"])
      assert Connection.rpc(pid, ["getblockpeak"]) == ["ok"]
    end

    test "stops cleanly when a relay rejects a ticket" do
      req = <<1>>
      ticket = ticketv2()

      state = %Connection{
        events: :queue.new(),
        fleet: <<0::160>>,
        server: "relay",
        server_ports: [],
        pending_tickets: %{req => ticket}
      }

      assert {:stop, :normal, %Connection{pending_tickets: %{}}} =
               Connection.handle_ticket(state, ticket, [req, ["error", "signature mismatch"]])
    end

    test "handles ssl_closed immediately while waiting for ticket reply instead of timing out" do
      req = <<2>>
      call_req = <<3>>
      socket = make_ref()
      caller = self()
      from = {caller, make_ref()}

      state = %Connection{
        events: :queue.new(),
        fleet: <<0::160>>,
        server: "relay.example",
        server_ports: [],
        socket: socket,
        pending_tickets: %{req => ticketv2()},
        recv_id: %{call_req => %Connection.Cmd{cmd: "getobject", reply: from}}
      }

      send(self(), {:ssl_closed, socket})

      assert {:noreply, reset_state, {:continue, :init}} =
               Connection.wait_for_ticket(req, state, 50)

      assert %Connection{socket: nil, pending_tickets: %{}, reset_count: 1} = reset_state
      from_ref = elem(from, 1)
      assert_receive {^from_ref, [^call_req, ["error", "remote_closed"]]}, 500
    end

    test "handles ssl_error immediately while waiting for ticket reply" do
      req = <<4>>
      socket = make_ref()

      state = %Connection{
        events: :queue.new(),
        fleet: <<0::160>>,
        server: "relay.example",
        server_ports: [],
        socket: socket,
        pending_tickets: %{req => ticketv2()}
      }

      send(self(), {:ssl_error, socket, :closed})

      assert {:noreply, %Connection{socket: nil, pending_tickets: %{}}, {:continue, :init}} =
               Connection.wait_for_ticket(req, state, 50)
    end

    test "stops cleanly on :stop while waiting for ticket reply" do
      req = <<5>>
      socket = make_ref()

      state = %Connection{
        events: :queue.new(),
        fleet: <<0::160>>,
        server: "relay.example",
        server_ports: [],
        socket: socket,
        pending_tickets: %{req => ticketv2()}
      }

      send(self(), :stop)

      assert {:stop, :normal, ^state} = Connection.wait_for_ticket(req, state, 50)
    end
  end

  describe "Connection.should_report_peak?/3" do
    test "Base reports first peak, aligned stride-25 boundaries, large gaps, and reorgs" do
      base = DiodeClient.Shell.Base
      b = fn n -> %{"number" => DiodeClient.Rlpx.uint2bin(n)} end

      assert Connection.peak_report_stride(base) == 25
      assert Connection.should_report_peak?(base, nil, b.(103)) == true
      assert Connection.should_report_peak?(base, b.(103), b.(104)) == false
      assert Connection.should_report_peak?(base, b.(103), b.(124)) == false
      assert Connection.should_report_peak?(base, b.(103), b.(125)) == true
      assert Connection.should_report_peak?(base, b.(125), b.(126)) == false
      assert Connection.should_report_peak?(base, b.(125), b.(174)) == false
      assert Connection.should_report_peak?(base, b.(125), b.(175)) == true
      # Catch-up when a stride boundary was missed
      assert Connection.should_report_peak?(base, b.(101), b.(151)) == true
      # Reorg / height decrease
      assert Connection.should_report_peak?(base, b.(125), b.(124)) == true
    end

    test "non-Base shells report every peak" do
      b = fn n -> %{"number" => DiodeClient.Rlpx.uint2bin(n)} end

      assert Connection.peak_report_stride(DiodeClient.Shell) == 1
      assert Connection.should_report_peak?(DiodeClient.Shell, b.(10), b.(11)) == true

      assert Connection.should_report_peak?(DiodeClient.Shell.OasisSapphire, b.(10), b.(11)) ==
               true
    end

    test "handles missing number field safely" do
      base = DiodeClient.Shell.Base
      assert Connection.should_report_peak?(base, nil, %{}) == true
      assert Connection.should_report_peak?(base, %{}, %{"number" => <<25>>}) == true
    end

    test "publishes same-height reorgs with a different block_hash and skips identical duplicates" do
      base = DiodeClient.Shell.Base
      a = %{"number" => DiodeClient.Rlpx.uint2bin(103), "block_hash" => <<1::256>>}
      b = %{"number" => DiodeClient.Rlpx.uint2bin(103), "block_hash" => <<2::256>>}

      assert Connection.should_report_peak?(base, a, b) == true
      assert Connection.should_report_peak?(base, a, a) == false
    end

    test "report_info clears last_reported_info so reused connections recover Manager state" do
      cached_info = %{
        latency: 100,
        server_address: <<1::160>>,
        peaks: %{},
        open_port_count: 0,
        reset_count: 0,
        max_uptime: nil,
        started_at: 0
      }

      state = %Connection{
        events: :queue.new(),
        fleet: <<0::160>>,
        server: "relay.example",
        server_ports: [],
        latency: 100,
        server_address: <<1::160>>,
        reported_peaks: %{},
        last_reported_info: cached_info
      }

      test_pid = self()

      tracer =
        spawn_link(fn ->
          receive do
            {:trace, ^test_pid, :call, call} -> send(test_pid, {:traced, call})
          end
        end)

      :erlang.trace(test_pid, true, [:call, {:tracer, tracer}])
      :erlang.trace_pattern({DiodeClient.Manager, :update_info, 2}, true, [:local])

      try do
        assert {:noreply, %Connection{last_reported_info: ^cached_info}} =
                 Connection.handle_info(:report_info, state)

        assert_receive {:traced, {DiodeClient.Manager, :update_info, [^test_pid, ^cached_info]}},
                       500
      after
        :erlang.trace(test_pid, false, [:call])
        :erlang.trace_pattern({DiodeClient.Manager, :update_info, 2}, false, [:local])
      end
    end
  end

  describe "Shell.rpc_retriable" do
    test "retries on another connection after the first is killed mid-call" do
      {:ok, bad} = StubConn.start(hang: true, notify: self())
      {:ok, good} = StubConn.start(reply: ["retried"])

      attempts = :atomics.new(1, signed: false)
      parent = self()

      get_conn = fn ->
        case :atomics.add_get(attempts, 1, 1) do
          1 -> bad
          _ -> good
        end
      end

      spawn(fn ->
        send(parent, {:retry_result, Shell.rpc_retriable(["getblockpeak"], get_conn)})
      end)

      assert_receive :rpc_accepted, 1_000
      ref = Process.monitor(bad)
      Process.exit(bad, :kill)
      assert_receive {:DOWN, ^ref, :process, ^bad, :killed}

      assert_receive {:retry_result, ["retried"]}, 1_000
      assert :atomics.get(attempts, 1) == 2
    end

    test "retries on another connection when the first stops without reply" do
      {:ok, bad} = StubConn.start(die: true)
      {:ok, good} = StubConn.start(reply: ["from-good"])

      attempts = :atomics.new(1, signed: false)

      get_conn = fn ->
        case :atomics.add_get(attempts, 1, 1) do
          1 -> bad
          _ -> good
        end
      end

      assert Shell.rpc_retriable(["getaccount", 1, <<0::160>>], get_conn) == ["from-good"]
      assert :atomics.get(attempts, 1) == 2
    end

    test "await_all does not raise when a killed connection is retried successfully" do
      {:ok, bad} = StubConn.start(die: true)
      {:ok, good} = StubConn.start(reply: ["ok"])

      attempts = :atomics.new(1, signed: false)

      get_conn = fn ->
        case :atomics.add_get(attempts, 1, 1) do
          1 -> bad
          _ -> good
        end
      end

      assert Shell.await_all([fn -> Shell.rpc_retriable(["ping"], get_conn) end]) == [["ok"]]
    end

    test "retries on another connection after bad input from an unsupported-chain relay" do
      {:ok, bad} = StubConn.start(error: [<<1, 145>>, "bad input"])
      {:ok, good} = StubConn.start(reply: ["root"])

      attempts = :atomics.new(1, signed: false)

      get_conn = fn ->
        case :atomics.add_get(attempts, 1, 1) do
          1 -> bad
          _ -> good
        end
      end

      assert Shell.rpc_retriable(["base:getaccountroot", 1, <<0::160>>], get_conn) == ["root"]
      assert :atomics.get(attempts, 1) == 2
    end

    test "retries on another connection after block not found" do
      {:ok, bad} = StubConn.start(error: "block not found")
      {:ok, good} = StubConn.start(reply: ["header"])

      attempts = :atomics.new(1, signed: false)

      get_conn = fn ->
        case :atomics.add_get(attempts, 1, 1) do
          1 -> bad
          _ -> good
        end
      end

      assert Shell.rpc_retriable(["base:getblockheader", 1], get_conn) == ["header"]
      assert :atomics.get(attempts, 1) == 2
    end

    test "does not retry on unrelated RPC errors" do
      {:ok, bad} = StubConn.start(error: "transaction_rejected")

      attempts = :atomics.new(1, signed: false)

      get_conn = fn ->
        :atomics.add_get(attempts, 1, 1)
        bad
      end

      assert Shell.rpc_retriable(["base:sendtransaction", <<>>], get_conn) ==
               {:error, "transaction_rejected"}

      assert :atomics.get(attempts, 1) == 1
    end
  end

  describe "Connection.idle_until/2" do
    test "returns immediately without :timeout_value when deadline has already passed" do
      state = %Connection{
        events: :queue.new(),
        fleet: <<0::160>>,
        server: "relay.example",
        server_ports: []
      }

      past_deadline = System.monotonic_time(:millisecond) - 100
      send(self(), :ping)

      assert Connection.idle_until(state, past_deadline) == state
      # Short-circuits without scanning or consuming queued messages.
      assert_received :ping
    end

    test "returns once deadline expires while handling :ping messages" do
      state = %Connection{
        events: :queue.new(),
        fleet: <<0::160>>,
        server: "relay.example",
        server_ports: []
      }

      deadline = System.monotonic_time(:millisecond) + 30
      send(self(), :ping)
      send(self(), :ping)

      assert Connection.idle_until(state, deadline) == state
      assert System.monotonic_time(:millisecond) >= deadline
    end
  end

  describe "Connection :peerid" do
    test "replies with cached server_wallet without calling Certs.extract" do
      wallet = DiodeClient.Wallet.new()

      state = %Connection{
        events: :queue.new(),
        fleet: <<0::160>>,
        server: "relay.example",
        server_ports: [],
        server_wallet: wallet,
        socket: :closed_socket
      }

      assert {:noreply, ^state} = Connection.handle_info({self(), :peerid}, state)
      assert_receive {:ret, ^wallet}
    end
  end
end
