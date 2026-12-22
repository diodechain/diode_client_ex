defmodule DiodeClient.PortRelayCacheTest do
  use ExUnit.Case, async: false

  alias DiodeClient.{Connection, Port, PortRelayCache, Wallet}

  setup do
    ensure_cache_table()
    :ets.delete_all_objects(PortRelayCache)
    :ok
  end

  defp ensure_cache_table do
    if :ets.whereis(PortRelayCache) == :undefined do
      :ets.new(PortRelayCache, [:named_table, :set, :public, read_concurrency: true])
    end
  end

  test "put and prioritize promote matching cached relay" do
    dest = :crypto.strong_rand_bytes(20)
    relay_a = {:a, %{server_address: "relay-a"}}
    relay_b = {:b, %{server_address: "relay-b"}}
    relay_c = {:c, %{server_address: "relay-c"}}

    assert :ok = Port.put_cached_relay(dest, [], "relay-b")
    assert Port.cached_relay_addr(dest, []) == "relay-b"

    assert Port.prioritize_cached_relay([relay_a, relay_b, relay_c], dest, []) ==
             [relay_b, relay_a, relay_c]
  end

  test "expired entry is ignored" do
    dest = :crypto.strong_rand_bytes(20)
    stale_ts = System.monotonic_time(:millisecond) - 6 * 60 * 1_000
    :ets.insert(PortRelayCache, {{dest, false}, {"relay-old", stale_ts}})

    assert Port.cached_relay_addr(dest, []) == nil
  end

  test "evict_cached_relay_if_match only evicts matching relay address" do
    dest = :crypto.strong_rand_bytes(20)
    assert :ok = Port.put_cached_relay(dest, [], "relay-fresh")

    assert :ok = Port.evict_cached_relay_if_match(dest, [], "relay-stale")
    assert Port.cached_relay_addr(dest, []) == "relay-fresh"

    assert :ok = Port.evict_cached_relay_if_match(dest, [], "relay-fresh")
    assert Port.cached_relay_addr(dest, []) == nil
  end

  test "portopen and portopen2 cache keys are isolated" do
    dest = :crypto.strong_rand_bytes(20)
    assert :ok = Port.put_cached_relay(dest, [access: "rw"], "relay-normal")
    assert :ok = Port.put_cached_relay(dest, [access: "rw2"], "relay-seed")

    assert Port.cached_relay_addr(dest, access: "rw") == "relay-normal"
    assert Port.cached_relay_addr(dest, access: "rw2") == "relay-seed"

    assert :ok = Port.evict_cached_relay_if_match(dest, [access: "rw2"], "relay-seed")
    assert Port.cached_relay_addr(dest, access: "rw") == "relay-normal"
    assert Port.cached_relay_addr(dest, access: "rw2") == nil
  end

  test "handles nil address and missing ETS table safely" do
    dest = :crypto.strong_rand_bytes(20)
    assert :ok = Port.put_cached_relay(dest, [], nil)
    assert :ok = Port.evict_cached_relay_if_match(dest, [], nil)

    :ets.delete(PortRelayCache)
    on_exit(fn -> ensure_cache_table() end)

    assert Port.cached_relay_addr(dest, []) == nil
    assert :ok = Port.put_cached_relay(dest, [], "relay-a")
    assert :ok = Port.evict_cached_relay_if_match(dest, [], "relay-a")
  end

  test "Connection.ssl_options sets nodelay, delay_send: false, and 64KB buffer" do
    if :persistent_term.get({DiodeClient, :wallet}, nil) == nil do
      DiodeClient.set_wallet(Wallet.new())
    end

    opts = Connection.ssl_options(role: :client)
    assert Keyword.get(opts, :nodelay) == true
    assert Keyword.get(opts, :delay_send) == false
    assert Keyword.get(opts, :buffer) == 65_536
  end
end
