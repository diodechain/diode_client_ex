defmodule DiodeClient.ConnectionSubscribeTest do
  use ExUnit.Case, async: false
  import ExUnit.CaptureLog

  alias DiodeClient.Connection

  defmodule FakeShell do
    @moduledoc false
    def prefix, do: "sapphire:"
    def block_time, do: 60_000
  end

  defmodule FastShell do
    @moduledoc false
    def prefix, do: "sapphire:"
    def block_time, do: 10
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
      {:reply, Map.get(state, :mark_reply, {:ok, make_ref()}), state}
    end

    def handle_call({:rpc, cmd, req, rlp, time, pid, _conn_ref}, from, state) do
      handle_call({:rpc, cmd, req, rlp, time, pid}, from, state)
    end

    def handle_call({:rpc, _cmd, _req, _rlp, _time, _pid}, _from, state = %{die: true}) do
      {:stop, :normal, state}
    end

    def handle_call({:rpc, _cmd, _req, _rlp, _time, _pid}, from, state = %{hang: true}) do
      if notify = state[:notify], do: send(notify, :rpc_accepted)
      {:noreply, Map.put(state, :from, from)}
    end

    def handle_call({:rpc, cmd, req, _rlp, _time, _pid}, _from, state = %{rpc_fun: fun}) do
      case fun.(cmd, req) do
        {:response, rest} -> {:reply, [req, ["response" | List.wrap(rest)]], state}
        {:error, reason} -> {:reply, [req, ["error" | List.wrap(reason)]], state}
      end
    end

    def handle_call({:rpc, _cmd, req, _rlp, _time, _pid}, _from, state = %{rpc_reply: rest}) do
      {:reply, [req, ["response" | List.wrap(rest)]], state}
    end

    def handle_call({:rpc, _cmd, req, _rlp, _time, _pid}, _from, state = %{rpc_error: reason}) do
      {:reply, [req, ["error" | List.wrap(reason)]], state}
    end

    @impl true
    def handle_cast(msg, state) do
      if notify = state[:notify], do: send(notify, {:cast, msg})
      {:noreply, state}
    end
  end

  defmodule WrappedConnection do
    @moduledoc false
    use GenServer

    def start(state), do: GenServer.start(__MODULE__, state)

    @impl true
    def init(state) do
      Process.flag(:trap_exit, true)
      {:ok, state}
    end

    @impl true
    def handle_call(:state, _from, state), do: {:reply, state, state}
    def handle_call(msg, from, state), do: Connection.handle_call(msg, from, state)

    @impl true
    def handle_cast(msg, state), do: Connection.handle_cast(msg, state)

    @impl true
    def handle_info(msg, state), do: Connection.handle_info(msg, state)

    @impl true
    def terminate(reason, state), do: Connection.terminate(reason, state)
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
        conn_ref: make_ref(),
        conns: 1,
        subscribed: %{},
        pollers: %{}
      },
      overrides
    )
  end

  describe "rpc/3 disconnect_log_level and conn_ref" do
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

    test "reset_on_timeout: false casts :rpc_forget instead of :rpc_timeout" do
      {:ok, pid} = StubSubscribeConn.start(hang: true, notify: self())

      assert Connection.rpc(pid, ["sapphire:subscribe"],
               timeout: 20,
               reset_on_timeout: false,
               conn_ref: make_ref()
             ) == {:error, :timeout}

      assert_receive {:cast, {:rpc_forget, _req}}, 200
      refute_receive {:cast, {:rpc_timeout, _req}}, 50
    end

    test "stale conn_ref RPC replies remote_closed immediately without inserting into recv_id" do
      state = base_state(%{conn_ref: make_ref()})
      stale_ref = make_ref()
      req = <<9>>

      assert {:reply, [^req, ["error", "remote_closed"]], ^state} =
               Connection.handle_call(
                 {:rpc, "sapphire:subscribe", req, <<>>, 0, self(), stale_ref},
                 {self(), make_ref()},
                 state
               )
    end
  end

  describe "subscribe_block!/2 allowlist poller gating" do
    test "does not start poller on [\"ok\"], remote_closed, invalid chain, 401 bad input, or unexpected replies" do
      cases = [
        [rpc_reply: ["ok"]],
        [rpc_error: "remote_closed"],
        [rpc_error: "invalid chain"],
        [rpc_error: [<<1, 145>>, "invalid chain"]],
        [rpc_error: [<<1, 145>>, "bad input"]],
        [rpc_error: "bad input"],
        [rpc_reply: []],
        [rpc_reply: ["ok", "extra"]]
      ]

      for opts <- cases do
        {:ok, pid} = StubSubscribeConn.start([{:notify, self()} | opts])

        capture_log([level: :warning], fn ->
          assert :ok = Connection.__test_subscribe_block__(pid, FakeShell)
        end)

        refute_receive {:cast, {:start_poller, _, _}}, 30
      end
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

    test "starts poller with conn_ref on legacy unsupported command error" do
      ref = make_ref()

      {:ok, pid} =
        StubSubscribeConn.start(
          mark_reply: {:ok, ref},
          rpc_error: "unknown_command",
          notify: self()
        )

      assert :ok = Connection.__test_subscribe_block__(pid, FakeShell)
      assert_receive {:cast, {:start_poller, FakeShell, ^ref}}, 200
    end

    test "returns :ok cleanly when connection dies before mark_subscribed" do
      {:ok, pid} = Agent.start(fn -> :ok end)
      ref = Process.monitor(pid)
      Process.exit(pid, :kill)
      assert_receive {:DOWN, ^ref, :process, ^pid, :killed}

      assert :ok = Connection.__test_subscribe_block__(pid, FakeShell)
    end
  end

  describe "poll/4 behavior" do
    test "sends conn_ref-tagged peak and stops cleanly on :stop" do
      conn_ref = make_ref()
      parent = self()

      {:ok, stub} =
        StubSubscribeConn.start(
          rpc_fun: fn
            "sapphire:getblockpeak", _req -> {:response, [<<1>>]}
            "sapphire:getblockheader", _req -> {:response, [%{"number" => <<1>>}]}
          end
        )

      poller =
        spawn(fn ->
          mon = Process.monitor(stub)
          send(parent, :poller_ready)
          Connection.__test_poll__(parent, FastShell, conn_ref, mon)
        end)

      assert_receive :poller_ready, 200
      # Use a small wrapper forwarding calls to stub so poll sends {:peak, ...} to parent.
      Process.exit(poller, :shutdown)

      {:ok, rpc_proxy} =
        GenServer.start(
          __MODULE__.RpcProxy,
          {stub, parent}
        )

      poller2 =
        spawn(fn ->
          mon_ref = Process.monitor(rpc_proxy)
          Connection.__test_poll__(rpc_proxy, FastShell, conn_ref, mon_ref)
        end)

      assert_receive {:peak_msg, {:peak, FastShell, ^conn_ref, %{"number" => <<1>>}}}, 500
      poller_mon = Process.monitor(poller2)
      send(poller2, :stop)
      assert_receive {:DOWN, ^poller_mon, :process, ^poller2, :normal}, 500
    end

    test "exits immediately on remote_closed and 401 bad input" do
      for err <- ["remote_closed", [<<1, 145>>, "bad input"], "invalid chain"] do
        {:ok, stub} = StubSubscribeConn.start(rpc_error: err)
        conn_ref = make_ref()

        poller =
          spawn(fn ->
            mon = Process.monitor(stub)
            Connection.__test_poll__(stub, FastShell, conn_ref, mon)
          end)

        poller_mon = Process.monitor(poller)
        assert_receive {:DOWN, ^poller_mon, :process, ^poller, :normal}, 500
      end
    end

    test "exits when monitored connection dies" do
      {:ok, stub} = StubSubscribeConn.start(rpc_error: :timeout)
      conn_ref = make_ref()

      poller =
        spawn(fn ->
          mon = Process.monitor(stub)
          Connection.__test_poll__(stub, FakeShell, conn_ref, mon)
        end)

      poller_mon = Process.monitor(poller)
      Process.exit(stub, :kill)
      assert_receive {:DOWN, ^poller_mon, :process, ^poller, :normal}, 500
    end
  end

  defmodule RpcProxy do
    @moduledoc false
    use GenServer

    @impl true
    def init({stub, test_pid}), do: {:ok, {stub, test_pid}}

    @impl true
    def handle_call(msg, _from, state = {stub, _test_pid}) do
      {:reply, GenServer.call(stub, msg), state}
    end

    @impl true
    def handle_info(msg, state = {_stub, test_pid}) do
      send(test_pid, {:peak_msg, msg})
      {:noreply, state}
    end
  end

  describe "poller lifecycle, conn_ref, and draining" do
    test "handle_info({:subscribe, shell}) with socket: nil records shell without subscribing" do
      state = base_state(%{socket: nil, conn_ref: nil, shells: MapSet.new()})
      assert {:noreply, next_state} = Connection.handle_info({:subscribe, FakeShell}, state)
      assert MapSet.member?(next_state.shells, FakeShell)
      assert next_state.pollers == %{}
    end

    test "conns changing mid-connection does not break conn_ref poller gating" do
      ref = make_ref()
      state = base_state(%{conn_ref: ref, conns: 1})

      assert {:reply, {:ok, ^ref}, marked} =
               Connection.handle_call(
                 {:mark_subscribed, FakeShell},
                 {self(), make_ref()},
                 state
               )

      # Simulate ticket "too_low" overwriting state.conns mid-connection
      bumped = %{marked | conns: 42}
      assert {:noreply, s1} = Connection.handle_cast({:start_poller, FakeShell, ref}, bumped)
      assert %{FakeShell => {poller_pid, _mon_ref}} = s1.pollers
      assert Process.alive?(poller_pid)

      reset_state = Connection.__test_reset__(s1)
      assert reset_state.pollers == %{}
      assert reset_state.conn_ref == nil

      # Stale ref ignored after reset even if conns were equal
      assert {:noreply, ^reset_state} =
               Connection.handle_cast({:start_poller, FakeShell, ref}, reset_state)
    end

    test "wrapped GenServer survives abnormal poller exit and clears subscribed while connected" do
      ref = make_ref()
      state = base_state(%{conn_ref: ref})
      {:ok, conn_pid} = WrappedConnection.start(state)
      conn_mon = Process.monitor(conn_pid)

      assert {:ok, ^ref} = GenServer.call(conn_pid, {:mark_subscribed, FakeShell})
      GenServer.cast(conn_pid, {:start_poller, FakeShell, ref})
      s1 = GenServer.call(conn_pid, :state)
      assert %{FakeShell => {poller_pid, _mon_ref}} = s1.pollers
      assert Map.has_key?(s1.subscribed, FakeShell)

      Process.exit(poller_pid, :kill)
      # Wait briefly for :DOWN handling
      Process.sleep(30)
      assert Process.alive?(conn_pid)
      s2 = GenServer.call(conn_pid, :state)
      assert s2.pollers == %{}
      refute Map.has_key?(s2.subscribed, FakeShell)

      refute_receive {:DOWN, ^conn_mon, :process, ^conn_pid, _}, 50
      GenServer.stop(conn_pid, :normal)
    end

    test ":stop while draining ports stops pollers immediately and blocks new pollers" do
      ref = make_ref()
      port_ref = <<1, 2, 3>>
      state = base_state(%{conn_ref: ref, ports: %{port_ref => {self(), :up}}})
      {:ok, conn_pid} = WrappedConnection.start(state)

      GenServer.cast(conn_pid, {:start_poller, FakeShell, ref})
      s1 = GenServer.call(conn_pid, :state)
      assert %{FakeShell => {poller_pid, _mon_ref}} = s1.pollers
      poller_mon = Process.monitor(poller_pid)

      send(conn_pid, :stop)
      assert_receive {:DOWN, ^poller_mon, :process, ^poller_pid, _}, 500
      s2 = GenServer.call(conn_pid, :state)
      assert s2.shutdown == true
      assert s2.pollers == %{}

      GenServer.cast(conn_pid, {:start_poller, FakeShell, ref})
      s3 = GenServer.call(conn_pid, :state)
      assert s3.pollers == %{}

      GenServer.stop(conn_pid, :normal)
    end

    test "terminate/2 stops tracked pollers" do
      ref = make_ref()
      state = base_state(%{conn_ref: ref})
      assert {:noreply, s1} = Connection.handle_cast({:start_poller, FakeShell, ref}, state)
      assert %{FakeShell => {poller_pid, _mon_ref}} = s1.pollers
      poller_mon = Process.monitor(poller_pid)

      assert :ok = Connection.terminate(:normal, s1)
      assert_receive {:DOWN, ^poller_mon, :process, ^poller_pid, _}, 500
    end

    test "stale conn_ref {:peak, shell, old_ref, block} is ignored" do
      state = base_state(%{conn_ref: make_ref(), peaks: %{}})
      old_ref = make_ref()

      assert {:noreply, ^state} =
               Connection.handle_info({:peak, FakeShell, old_ref, %{"number" => <<1>>}}, state)
    end
  end
end
