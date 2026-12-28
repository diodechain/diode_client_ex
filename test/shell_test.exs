defmodule DiodeClientShellTest do
  use ExUnit.Case
  @moduletag timeout: 5_000

  defmodule ErrorShell do
    def call(_id, "Nonce", ["address"], [_addr], _opts) do
      {:error, %{"code" => -32_005, "message" => "rate limit exceeded"}}
    end
  end

  test "await_all" do
    promise = fn -> :ok end
    assert DiodeClient.Shell.await_all([promise]) == [:ok]
  end

  test "await_all failure" do
    promise = fn -> raise "error" end
    assert_raise RuntimeError, fn -> DiodeClient.Shell.await_all([promise]) end
  end

  test "retired Moonbeam chain id returns nil and Base is default ticket shell" do
    assert DiodeClient.shell_for_chain_id(1284) == nil
    assert DiodeClient.shell_for_chain_id(8453) == DiodeClient.Shell.Base
    assert DiodeClient.shell_for_chain_id(15) == DiodeClient.Shell
    assert DiodeClient.Manager.ticket_shell() == DiodeClient.Shell.Base
    assert DiodeClient.Manager.default_shells() == [DiodeClient.Shell.Base, DiodeClient.Shell]
    refute DiodeClient.Shell.Moonbeam in DiodeClient.shells()
    refute DiodeClient.Shell.Moonbeam in DiodeClient.Contracts.Factory.shells()
  end

  test "Common.get_meta_nonce/4 returns RPC error tuple instead of raising CaseClauseError" do
    assert DiodeClient.Shell.Common.get_meta_nonce(
             ErrorShell,
             <<2::160>>,
             %{},
             identity: <<1::160>>
           ) == {:error, %{"code" => -32_005, "message" => "rate limit exceeded"}}
  end

  test "Certs.extract_safe/1 extracts pubkey on live socket and returns {:error, :closed} after close" do
    server_opts = DiodeClient.Connection.ssl_options(role: :server)
    client_opts = DiodeClient.Connection.ssl_options(role: :client)
    {:ok, listen} = :ssl.listen(0, [{:active, false} | server_opts])
    {:ok, {_addr, port}} = :ssl.sockname(listen)

    {client_sock, server_sock} =
      try do
        server =
          Task.async(fn ->
            {:ok, accept_sock} = :ssl.transport_accept(listen, 2_000)
            {:ok, tls_sock} = :ssl.handshake(accept_sock, 2_000)
            tls_sock
          end)

        {:ok, c_sock} = :ssl.connect(~c"127.0.0.1", port, client_opts, 2_000)
        s_sock = Task.await(server, 2_000)
        assert {:ok, pubkey} = DiodeClient.Certs.extract_safe(c_sock)
        assert is_binary(pubkey) and byte_size(pubkey) > 0
        {c_sock, s_sock}
      after
        :ssl.close(listen)
      end

    :ssl.close(client_sock)
    :ssl.close(server_sock)

    assert {:error, :closed} = DiodeClient.Certs.extract_safe(client_sock)
  end
end
