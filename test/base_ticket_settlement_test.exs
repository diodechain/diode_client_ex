defmodule DiodeClient.BaseTicketSettlementTest do
  use ExUnit.Case, async: false
  alias DiodeClient.{Base16, Contracts.Factory, Ticket, TicketV2, Wallet}
  import TicketV2, only: [ticketv2: 1]

  @base_dev_fleet Base16.decode("0x5c6ED819886b77017baAf81ef0E7abEAcb17bD1D")
  @base_fleet_impl Base16.decode("0x86f282834abbaaa082b4a9b472239487a42f3871")

  test "fleet_address/0 defaults to Base DevFleetContract" do
    prev = :persistent_term.get({DiodeClient, :fleet_address}, :unset)
    :persistent_term.erase({DiodeClient, :fleet_address})

    on_exit(fn ->
      if prev == :unset do
        :persistent_term.erase({DiodeClient, :fleet_address})
      else
        :persistent_term.put({DiodeClient, :fleet_address}, prev)
      end
    end)

    assert DiodeClient.fleet_address() == @base_dev_fleet
  end

  test "Factory.fleet_member_target for Base points to FleetContractUpgradeable v400" do
    assert Factory.fleet_member_target(DiodeClient.Shell.Base) == @base_fleet_impl
    assert Factory.fleet_member_target(DiodeClient.Shell.OasisSapphire) == <<0::160>>
  end

  test "TicketV2.raw/1 emits epoch at index 0 matching SubmitTicketRaw layout" do
    wallet = Wallet.new()
    server = Wallet.new()
    epoch = 693
    local_addr = Ticket.create_local_address([Wallet.address!(server)], 1_796_256_000)

    tck =
      ticketv2(
        server_id: Wallet.address!(server),
        chain_id: DiodeClient.Shell.Base.chain_id(),
        epoch: epoch,
        fleet_contract: @base_dev_fleet,
        total_connections: 3,
        total_bytes: 12_345,
        local_address: local_addr
      )
      |> Ticket.device_sign(Wallet.privkey!(wallet))

    raw = Ticket.raw(tck)
    assert length(raw) == 9
    assert Enum.at(raw, 0) == epoch
    assert Enum.at(raw, 1) == @base_dev_fleet
    assert Enum.at(raw, 2) == Wallet.address!(server)
    assert Enum.at(raw, 3) == 3
    assert Enum.at(raw, 4) == 12_345
    assert Enum.at(raw, 5) == DiodeClient.Hash.sha3_256(local_addr)
    assert Enum.at(raw, 8) in [27, 28]
  end

  test "Connection.do_create_ticket resets counters on epoch rollover without crashing" do
    wallet = Wallet.new()
    server = Wallet.new()
    prev_wallet = :persistent_term.get({DiodeClient, :wallet}, :unset)
    :persistent_term.put({DiodeClient, :wallet}, fn -> wallet end)

    on_exit(fn ->
      if prev_wallet == :unset do
        :persistent_term.erase({DiodeClient, :wallet})
      else
        :persistent_term.put({DiodeClient, :wallet}, prev_wallet)
      end
    end)

    epoch = 693

    prev_tck =
      ticketv2(
        server_id: Wallet.address!(server),
        chain_id: DiodeClient.Shell.Base.chain_id(),
        epoch: epoch,
        fleet_contract: @base_dev_fleet,
        total_connections: 7,
        total_bytes: 500_000,
        local_address: Ticket.create_local_address([Wallet.address!(server)], epoch * 2_592_000)
      )

    assert {1, 0} ==
             DiodeClient.Connection.ticket_counters_for_epoch(prev_tck, epoch + 1, 7, 500_000)

    assert {7, 500_000} ==
             DiodeClient.Connection.ticket_counters_for_epoch(prev_tck, epoch, 7, 500_000)

    assert {7, 500_000} ==
             DiodeClient.Connection.ticket_counters_for_epoch(:never, epoch + 1, 7, 500_000)
  end
end
