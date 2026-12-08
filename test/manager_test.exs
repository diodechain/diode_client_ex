defmodule DiodeClientManagerTest do
  @moduledoc """
  Tests for DiodeClient.Manager. Anvil-tagged tests require the Diode client
  application (interface) and optionally a running Anvil instance.
  """
  use ExUnit.Case, async: false
  @moduletag timeout: 15_000

  alias DiodeClient.Manager
  alias DiodeClient.Shell.Anvil
  alias DiodeClient.Rlpx

  setup do
    if Process.whereis(Manager) == nil do
      assert {:ok, _} = DiodeClient.interface_add("manager_test", DiodeClient.Sup)
    end

    Manager.await()
    :ok
  end

  describe "subscribe_peak" do
    @tag :anvil
    test "subscribe_peak and unsubscribe_peak roundtrip" do
      assert :ok = Manager.subscribe_peak(Anvil)
      assert :ok = Manager.unsubscribe_peak(Anvil)
    end

    @tag :anvil
    test "subscriber process exit cleans up without crashing Manager" do
      pid =
        spawn(fn ->
          Manager.subscribe_peak(Anvil)
          Process.sleep(:infinity)
        end)

      Process.sleep(100)
      Process.exit(pid, :kill)
      Process.sleep(100)

      # Manager should still be alive and responsive
      assert Process.whereis(Manager) != nil
      assert :ok = Manager.subscribe_peak(Anvil)
      assert :ok = Manager.unsubscribe_peak(Anvil)
    end

    @tag :anvil
    test "receives peak when Diode network produces new block" do
      # Manager tracks Base/Shell from Diode P2P; subscribe and wait for a block
      shell = DiodeClient.Shell.Base
      assert :ok = Manager.subscribe_peak(shell)

      received =
        receive do
          {Manager, ^shell, :peak, block} ->
            Rlpx.bin2uint(block["number"])
        after
          30_000 -> nil
        end

      assert :ok = Manager.unsubscribe_peak(shell)
      assert received != nil, "expected peak message (Base ~2s block time)"
    end

    @tag :anvil
    test "receives peak when Anvil produces new block via WebSocket" do
      # subscribe_peak(Anvil) starts LocalPeakPoller with eth_subscribe newHeads
      assert :ok = Manager.subscribe_peak(Anvil)

      # Mine a block to trigger WebSocket notification
      assert {:ok, _} = DiodeClient.Anvil.Helper.mine()

      received =
        receive do
          {Manager, Anvil, :peak, block} ->
            Rlpx.bin2uint(block["number"])
        after
          5_000 -> nil
        end

      assert :ok = Manager.unsubscribe_peak(Anvil)

      assert received != nil,
             "expected peak message from Anvil WebSocket (eth_subscribe newHeads)"
    end
  end

  describe "update and connected optimizations" do
    @tag :anvil
    test "get_peak is supported by majority chain consensus" do
      shell = DiodeClient.Shell.Base
      peak = Manager.get_peak(shell)
      assert is_map(peak) or peak == nil

      if peak != nil do
        peak_num = Rlpx.bin2uint(peak["number"])
        connected = Manager.connected_connections()

        supporting =
          Enum.count(connected, fn {_pid, %{peaks: peaks}} ->
            case peaks[shell] do
              nil -> false
              conn_peak -> Rlpx.bin2uint(conn_peak["number"]) >= peak_num
            end
          end)

        assert supporting >= div(length(connected), 2) + 1 or connected == [],
               "peak #{peak_num} should be at or below a majority of connection reports"
      end
    end

    @tag :anvil
    test "online? and get_connection consistency" do
      online = Manager.online?()

      if online do
        conn = Manager.get_connection()
        assert is_pid(conn), "online? true implies get_connection returns a connection pid"
      end
    end

    @tag :anvil
    test "connection_map and ranked_connections after many update cycles" do
      # Stress the update path by triggering multiple updates and verifying consistency
      shells = Manager.default_shells()

      for _ <- 1..5 do
        for shell <- shells do
          _ = Manager.get_peak(shell)
        end
      end

      conn_map = Manager.connection_map()
      assert is_map(conn_map)
      ranked = Manager.ranked_connections()
      assert is_list(ranked)
      assert length(ranked) == map_size(conn_map)
    end
  end

  test "set_online false sends stop to tracked connection pids" do
    parent = self()

    pid =
      spawn(fn ->
        receive do
          :stop -> send(parent, :connection_stopped)
        end
      end)

    state = %Manager{
      online: true,
      conns: %{pid => %Manager.Info{}}
    }

    result = Manager.__test_set_online__(state, false)

    assert_receive :connection_stopped
    assert result.online == false
    assert result.conns == %{}
  end

  test "local_shell? loads unloaded shell module before checking local_peak?/0" do
    :code.purge(Anvil)
    :code.delete(Anvil)
    refute :code.is_loaded(Anvil)

    assert Manager.__test_local_shell__(Anvil) == true
    assert Manager.__test_local_shell__(DiodeClient.Shell.Base) == false
    assert Manager.__test_local_shell__(:nonexistent_shell_module) == false
  end
end
