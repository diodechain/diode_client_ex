defmodule DiodeClient.ConnectionSubscribeTest do
  use ExUnit.Case, async: false
  import ExUnit.CaptureLog

  alias DiodeClient.Connection

  defmodule FakeShell do
    @moduledoc false
    def prefix, do: "sapphire:"
    def block_time, do: 60_000
  end

  defmodule StubSubscribeConn do
    @moduledoc false
    use GenServer

    def start(opts) do
      GenServer.start(__MODULE__, opts)
    end

    @impl true
    def init(opts) do
      {:ok, Map.new(opts)}
    end

    @impl true
    def handle_call({:mark_subscribed, _shell}, _from, state) do
      {:reply, Map.get(state, :mark_reply, {:ok, 1}), state}
    end

    def handle_call({:rpc, _cmd, _req, _rlp, _time, _pid}, _from, state = %{die: true}) do
      {:stop, :normal, state}
    end

    def handle_call({:rpc, _cmd, req, _rlp, _time, _pid}, _from, state = %{rpc_reply: rest}) do
      {:reply, [req, ["response" | List.wrap(rest)]], state}
    end

    def handle_call({:rpc, _cmd, req, _rlp, _time, _pid}, _from, state = %{rpc_error: reason}) do
      {:reply, [req, ["error", reason]], state}
    end

    @impl true
    def handle_cast(msg, state) do
      if notify = state[:notify], do: send(notify, {:cast, msg})
      {:noreply, state}
    end
  end

  defp base_state(overrides) do
    Map.merge(
      %Connection{
        events: :queue.new(),
        fleet: <<0::160>>,
        server: "relay.example",
        server_ports: [41_046],
        shells: MapSet.new(),
        socket: make_ref(),
        conns: 1,
        subscribed: %{},
        pollers: %{}
      },
      overrides
    )
  end

  describe "rpc/3 disconnect_log_level" do
    test "defaults to warning on remote_closed and connection_shutdown" do
      {:ok, pid} = StubSubscribeConn.start(rpc_error: "remote_closed")

      log =
        capture_log([level: :warning], fn ->
          assert Connection.rpc(pid, ["sapphire:subscribe"]) == {:error, "remote_closed"}
        end)

      assert log =~ "remote_closed"

      {:ok, dying_pid} = StubSubscribeConn.start(die: true)

      shutdown_log =
        capture_log([level: :warning], fn ->
          assert Connection.rpc(dying_pid, ["sapphire:subscribe"]) == {:error, "remote_closed"}
        end)

      assert shutdown_log =~ "connection_shutdown"
    end

    test "suppresses warning when disconnect_log_level is :debug" do
      {:ok, pid} = StubSubscribeConn.start(rpc_error: "remote_closed")

      log =
        capture_log([level: :warning], fn ->
          assert Connection.rpc(pid, ["sapphire:subscribe"], disconnect_log_level: :debug) ==
                   {:error, "remote_closed"}
        end)

      assert log == ""

      {:ok, dying_pid} = StubSubscribeConn.start(die: true)

      shutdown_log =
        capture_log([level: :warning], fn ->
          assert Connection.rpc(dying_pid, ["sapphire:subscribe"], disconnect_log_level: :debug) ==
                   {:error, "remote_closed"}
        end)

      assert shutdown_log == ""
    end
  end

  describe "subscribe_block!/2 poller gating" do
    test "does not start poller on remote_closed" do
      {:ok, pid} = StubSubscribeConn.start(rpc_error: "remote_closed", notify: self())

      log =
        capture_log([level: :warning], fn ->
          assert :ok = Connection.__test_subscribe_block__(pid, FakeShell)
        end)

      assert log == ""
      refute_receive {:cast, {:start_poller, _, _}}, 50
    end

    test "does not start poller on invalid chain" do
      {:ok, pid} = StubSubscribeConn.start(rpc_error: "invalid chain", notify: self())
      assert :ok = Connection.__test_subscribe_block__(pid, FakeShell)
      refute_receive {:cast, {:start_poller, _, _}}, 50
    end

    test "does not start poller when mark_subscribed returns false" do
      {:ok, pid} =
        StubSubscribeConn.start(
          mark_reply: false,
          rpc_error: "unknown_command",
          notify: self()
        )

      assert :ok = Connection.__test_subscribe_block__(pid, FakeShell)
      refute_receive {:cast, {:start_poller, _, _}}, 50
    end

    test "starts poller on legacy unsupported command error" do
      {:ok, pid} =
        StubSubscribeConn.start(
          mark_reply: {:ok, 7},
          rpc_error: "unknown_command",
          notify: self()
        )

      assert :ok = Connection.__test_subscribe_block__(pid, FakeShell)
      assert_receive {:cast, {:start_poller, FakeShell, 7}}, 200
    end

    test "returns :ok cleanly when connection dies before mark_subscribed" do
      {:ok, pid} = Agent.start(fn -> :ok end)
      ref = Process.monitor(pid)
      Process.exit(pid, :kill)
      assert_receive {:DOWN, ^ref, :process, ^pid, :killed}

      assert :ok = Connection.__test_subscribe_block__(pid, FakeShell)
    end
  end

  describe "poller lifecycle and socket gating" do
    test "handle_info({:subscribe, shell}) with socket: nil records shell without subscribing" do
      state = base_state(%{socket: nil, shells: MapSet.new()})
      assert {:noreply, next_state} = Connection.handle_info({:subscribe, FakeShell}, state)
      assert MapSet.member?(next_state.shells, FakeShell)
      assert next_state.pollers == %{}
    end

    test "handle_call({:mark_subscribed, shell}) rejects when disconnected and returns conn gen" do
      disconnected = base_state(%{socket: nil})

      assert {:reply, false, ^disconnected} =
               Connection.handle_call(
                 {:mark_subscribed, FakeShell},
                 {self(), make_ref()},
                 disconnected
               )

      connected = base_state(%{conns: 3})

      assert {:reply, {:ok, 3}, marked} =
               Connection.handle_call(
                 {:mark_subscribed, FakeShell},
                 {self(), make_ref()},
                 connected
               )

      assert {:reply, false, ^marked} =
               Connection.handle_call({:mark_subscribed, FakeShell}, {self(), make_ref()}, marked)
    end

    test "handle_cast({:start_poller, ...}) tracks one poller per shell and ignores stale generations" do
      state = base_state(%{conns: 2})

      assert {:noreply, ^state} = Connection.handle_cast({:start_poller, FakeShell, 1}, state)
      assert {:noreply, s1} = Connection.handle_cast({:start_poller, FakeShell, 2}, state)
      assert %{FakeShell => poller_pid} = s1.pollers
      assert Process.alive?(poller_pid)

      assert {:noreply, ^s1} = Connection.handle_cast({:start_poller, FakeShell, 2}, s1)

      reset_state = Connection.__test_reset__(s1)
      assert reset_state.pollers == %{}
      assert reset_state.conns == 3

      ref = Process.monitor(poller_pid)
      assert_receive {:DOWN, ^ref, :process, ^poller_pid, _reason}, 500

      assert {:noreply, ^reset_state} =
               Connection.handle_cast({:start_poller, FakeShell, 2}, reset_state)
    end

    test "handle_info({:EXIT, poller_pid, reason}) removes poller without crashing connection" do
      poller_pid = spawn(fn -> :ok end)
      state = base_state(%{pollers: %{FakeShell => poller_pid}})

      assert {:noreply, next_state} =
               Connection.handle_info({:EXIT, poller_pid, :killed}, state)

      assert next_state.pollers == %{}
    end
  end
end
