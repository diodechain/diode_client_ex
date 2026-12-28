defmodule DiodeClient.Shell.Common do
  @moduledoc """
  Common functions for the shell implementations.
  """

  require Logger

  alias DiodeClient.{
    ABI,
    Base16,
    Connection,
    Hash,
    IdentityRequest,
    MetaTransaction,
    Rlp,
    Rlpx,
    Shell,
    Transaction,
    Wallet
  }

  defmacro __using__(opts \\ []) do
    meta_transactions = Keyword.get(opts, :meta_transactions, false)

    quote bind_quoted: [meta_transactions: meta_transactions] do
      alias DiodeClient.{ABI, Shell, Wallet}
      alias DiodeClient.Shell.Common

      if __MODULE__ != DiodeClient.Shell and __MODULE__ != DiodeClient.Shell.Anvil do
        def rpc(args), do: DiodeClient.Shell.chain_rpc(__MODULE__, args)
        def cached_rpc(args), do: DiodeClient.Shell.chain_cached_rpc(__MODULE__, args)
        def uncache_rpc(args), do: DiodeClient.Shell.chain_uncache_rpc(__MODULE__, args)
      end

      if __MODULE__ != DiodeClient.Shell.Anvil do
        def peak(), do: DiodeClient.Manager.get_peak(__MODULE__)
      end

      def peak_number(block \\ peak()) do
        DiodeClient.Block.number(block)
      end

      def get_account_value(address, key = <<_::256>>, peak \\ peak())
          when is_binary(address) or is_integer(address) do
        hd(get_account_values(address, [key], peak))
      end

      if __MODULE__ != DiodeClient.Shell and __MODULE__ != DiodeClient.Shell.Anvil do
        def get_account(address, peak \\ peak()),
          do: Common.get_account(__MODULE__, address, peak)

        def get_account_root(address, peak \\ peak()),
          do: Common.get_account_root(__MODULE__, address, peak)

        def get_account_values(address, keys, peak \\ peak())
            when is_list(keys) and (is_binary(address) or is_integer(address)),
            do: Common.get_account_values(__MODULE__, address, keys, peak)
      end

      if __MODULE__ == DiodeClient.Shell.Base do
        def call(address, method, types, args, opts \\ []) do
          Common.call(__MODULE__, address, method, types, args, opts)
        end
      end

      if meta_transactions == :identity do
        def send_transaction(address, function_name, types, values, opts \\ [])
            when is_list(types) and is_list(values) do
          if Keyword.get(opts, :meta_transaction, false) do
            wallet = DiodeClient.ensure_wallet()
            from = Wallet.address!(wallet)

            with nonce when is_integer(nonce) <-
                   Keyword.get(opts, :nonce) || get_meta_nonce(from, peak(), opts) do
              create_meta_transaction(address, function_name, types, values, nonce, opts)
              |> send_transaction()
            end
          else
            create_transaction(address, function_name, types, values, opts)
            |> send_transaction()
          end
        end

        def create_transaction(address, function_name, types, values, opts \\ [])
            when is_list(types) and is_list(values) do
          callcode = ABI.encode_call(function_name, types, values)
          Common.create_transaction(__MODULE__, address, callcode, Map.new(opts))
        end

        def create_meta_transaction(address, function_name, types, values, nonce, opts \\ [])
            when is_list(types) and is_list(values) do
          callcode = ABI.encode_call(function_name, types, values)
          opts = Keyword.put(opts, :from, Common.identity_address(__MODULE__, opts))
          Common.create_meta_transaction(__MODULE__, address, callcode, nonce, opts)
        end

        def get_meta_nonce(address, peak \\ peak(), opts \\ []),
          do: Common.get_meta_nonce(__MODULE__, address, peak, opts)
      end

      def get_transaction_receipt(tx_hash),
        do: Common.get_transaction_receipt(__MODULE__, tx_hash)

      def gas_price(), do: Common.gas_price(__MODULE__)

      if __MODULE__ != DiodeClient.Shell.Anvil do
        def send_transaction(tx), do: Common.send_transaction(__MODULE__, tx)
      end

      if __MODULE__ != DiodeClient.Shell.Anvil do
        def get_block_header(block_index), do: Common.get_block_header(__MODULE__, block_index)
      end

      defp maybe_hex(x = "0x" <> _), do: x
      defp maybe_hex(x), do: DiodeClient.Base16.encode(x, false)
    end
  end

  @tx_rpc_timeout 30_000
  @tx_failover_attempts 3
  @tx_failover_total_timeout 45_000

  def send_transaction(shell, tx = %IdentityRequest{}) do
    rlp = IdentityRequest.to_rlp(tx) |> Rlp.encode!()
    {rpc_with_tx_failover(shell, [shell.prefix() <> "sendmetatransaction", rlp]), tx}
  end

  def send_transaction(shell, tx = %Transaction{}) do
    rlp = Transaction.to_rlp(tx) |> Rlp.encode!()
    {rpc_with_tx_failover(shell, [shell.prefix() <> "sendtransaction", rlp]), tx}
  end

  def send_transaction(shell, tx = %MetaTransaction{}) do
    rlp = MetaTransaction.to_rlp(tx) |> Rlp.encode!()
    {rpc_with_tx_failover(shell, [shell.prefix() <> "sendmetatransaction", rlp]), tx}
  end

  defp rpc_with_tx_failover(shell, cmd) do
    candidates = DiodeClient.Manager.tx_relay_candidates(shell)
    started_at = System.monotonic_time(:millisecond)
    rpc_with_tx_failover(shell, cmd, candidates, started_at, 0, @tx_rpc_timeout)
  end

  defp rpc_with_tx_failover(_shell, _cmd, _candidates, _started_at, attempts, _timeout)
       when attempts >= @tx_failover_attempts do
    {:error, :relay_exhausted}
  end

  defp rpc_with_tx_failover(_shell, _cmd, [], _started_at, _attempts, _timeout) do
    {:error, :relay_exhausted}
  end

  defp rpc_with_tx_failover(shell, cmd, [pid | rest], started_at, attempts, timeout) do
    if System.monotonic_time(:millisecond) - started_at > @tx_failover_total_timeout do
      {:error, :relay_exhausted}
    else
      case Connection.rpc(pid, cmd, timeout: timeout) do
        {:error, :timeout} ->
          rpc_with_tx_failover(shell, cmd, rest, started_at, attempts + 1, timeout)

        {:error, "remote_closed"} ->
          DiodeClient.Manager.connection_rpc_failed(pid, :remote_closed)
          rpc_with_tx_failover(shell, cmd, rest, started_at, attempts + 1, timeout)

        result ->
          result
      end
    end
  end

  @doc false
  def __test_rpc_with_tx_failover__(shell, cmd, candidates, opts \\ []) do
    timeout = Keyword.get(opts, :timeout, @tx_rpc_timeout)
    started_at = System.monotonic_time(:millisecond)
    rpc_with_tx_failover(shell, cmd, candidates, started_at, 0, timeout)
  end

  def create_transaction(shell, address, data, opts) do
    wallet = Map.get(opts, :wallet) || DiodeClient.ensure_wallet()
    from = Wallet.address!(wallet)
    gas = Map.get(opts, :gas, shell.default_gas_limit())
    gas_price = Map.get(opts, :gas_price, 0)
    value = Map.get(opts, :value, 0)
    nonce = Map.get_lazy(opts, :nonce, fn -> shell.get_account(from).nonce end)
    version = Map.get(opts, :version, 0)
    access_list = Map.get(opts, :access_list, [])
    max_priority_fee_per_gas = Map.get(opts, :max_priority_fee_per_gas, 0)

    tx = %Transaction{
      to: nil,
      nonce: nonce,
      gasPrice: gas_price,
      gasLimit: gas,
      value: value,
      chain_id: shell.chain_id(),
      version: version,
      access_list: access_list,
      max_priority_fee_per_gas: max_priority_fee_per_gas
    }

    tx =
      case address do
        # Contract creation
        nil -> %Transaction{tx | init: data}
        # Normal transaction
        to when is_binary(to) -> %Transaction{tx | to: Hash.to_address(to), data: data}
      end

    if Map.get(opts, :sign, true) do
      Transaction.sign(tx, Wallet.privkey!(wallet))
    else
      %{tx | signature: {:fake, Wallet.address!(wallet)}}
    end
  end

  def call(shell, address, method, types, args, opts \\ []) do
    opts = Map.merge(Map.new(opts), %{sign: false})
    tx = create_transaction(shell, address, ABI.encode_call(method, types, args), opts)

    call_tx(shell, tx,
      block: Map.get(opts, :block, shell.peak()),
      result_types: Map.get(opts, :result_types)
    )
  end

  def call_tx(shell, transaction, opts \\ []) do
    block =
      case Keyword.get(opts, :block) do
        nil ->
          Base16.encode(shell.peak_number(), short: true)

        "latest" ->
          Base16.encode(shell.peak_number(), short: true)

        block when is_integer(block) ->
          Base16.encode(block, short: true)

        block when is_map(block) ->
          Base16.encode(DiodeClient.Block.number(block), short: true)
      end

    params =
      [
        %{
          from: Base16.encode(Transaction.from(transaction) || DiodeClient.address()),
          to: Base16.encode(transaction.to),
          value: Base16.encode(transaction.value, short: true),
          data: Base16.encode(transaction.data),
          gas: Base16.encode(transaction.gasLimit, short: true),
          gasPrice: Base16.encode(transaction.gasPrice, short: true)
        },
        block
      ]
      |> Jason.encode!()

    cmd = [shell.prefix() <> "rpc", "eth_call", params]

    with [json] <- shell.cached_rpc(cmd) do
      process_call_result(shell, json, opts)
    end
  end

  defp process_call_result(shell, json, opts) do
    case Jason.decode!(json) do
      %{"result" => result} ->
        Base16.decode(result)
        |> decode_result(Keyword.get(opts, :result_types))

      %{"code" => -32_000, "data" => %{} = data} ->
        case Map.values(data) do
          [%{"error" => "revert"} | _] ->
            :revert

          [%{"error" => error} | _] ->
            {:error, error}

          _ ->
            {:error, "unknown error"}
        end

      %{"error" => %{"code" => -32_000, "data" => %{} = data, "message" => message}} ->
        case Map.values(data) do
          [%{"error" => "revert"} | _] ->
            :revert

          [%{"error" => error} | _] ->
            {:error, error}

          _ ->
            {:error, message}
        end

      %{"error" => error} ->
        Logger.error("#{shell.prefix()}eth_call: #{inspect(error)}")
        {:error, error}
    end
  end

  def decode_result("", _types), do: :revert
  def decode_result(nil, _types), do: nil

  def decode_result(result, types) do
    case types do
      nil -> result
      types when is_list(types) -> DiodeClient.ABI.decode_args(types, result)
      type when is_binary(type) -> List.first(DiodeClient.ABI.decode_args([type], result))
    end
  end

  def get_transaction_receipt(shell, tx_hash) do
    params = Jason.encode!([tx_hash])
    cmd = [shell.prefix() <> "rpc", "eth_getTransactionReceipt", params]

    case eth_get_transaction_receipt_json(shell, cmd) do
      {:ok, json} ->
        case Jason.decode!(json) do
          %{"result" => result} ->
            result

          %{"error" => error} ->
            Logger.error("#{shell.prefix()}eth_getTransactionReceipt: #{inspect(error)}")
            nil
        end

      {:error, reason} ->
        Logger.warning("#{shell.prefix()}eth_getTransactionReceipt rpc: #{inspect(reason)}")
        nil
    end
  end

  # Replies from eth_getTransactionReceipt change from JSON null → object as soon as the tx is mined.
  # Routing them through Shell.cached_rpc/1 wedges the LRU: the first `"result": null` response is
  # cached indefinitely, so callers never observe the mined receipt even though the relay would
  # return one on an uncached call. Mirror cached_rpc resilience (moonbeam quirks, remote_closed
  # retry) but always hit the network.
  defp eth_get_transaction_receipt_json(shell, cmd) do
    case shell.rpc(cmd) do
      [json] when is_binary(json) ->
        if String.contains?(json, "failed to retrieve Runtime Api version") do
          {:error, :runtime_api_version}
        else
          {:ok, json}
        end

      {:error, "remote_closed"} ->
        case shell.rpc(cmd) do
          [json] when is_binary(json) -> {:ok, json}
          other -> {:error, other}
        end

      {:error, other} ->
        {:error, other}

      other ->
        {:error, {:unexpected, other}}
    end
  end

  def gas_price(shell) do
    cmd = [shell.prefix() <> "rpc", "eth_gasPrice", "[]"]

    with [json] <- shell.cached_rpc(cmd) do
      case Jason.decode!(json) do
        %{"result" => result} ->
          Base16.decode_int(result)

        %{"error" => error} ->
          Logger.error("#{shell.prefix()}eth_gasPrice: #{inspect(error)}")
          nil
      end
    end
  end

  def create_meta_transaction(shell, address, callcode, nonce, opts \\ [])
      when is_binary(callcode) do
    wallet = DiodeClient.ensure_wallet()
    from = Keyword.get(opts, :from) || Wallet.address!(wallet)
    gaslimit = Keyword.get(opts, :gas, shell.default_gas_limit())
    deadline = Keyword.get(opts, :deadline, System.os_time(:second) + 3600)

    %MetaTransaction{
      from: from,
      to: address,
      call: callcode,
      gaslimit: gaslimit,
      deadline: deadline,
      value: Keyword.get(opts, :value, 0),
      nonce: nonce,
      chain_id: shell.chain_id()
    }
    |> MetaTransaction.sign(wallet)
  end

  def get_block_header(shell, block_index) do
    case shell.cached_rpc([shell.prefix() <> "getblockheader", block_index]) do
      [block] when is_map(block) -> block
      [block] -> Rlpx.list2map(block)
    end
  end

  def get_meta_nonce(shell, address, peak, opts) do
    id = identity_address(shell, opts)

    shell.call(id, "Nonce", ["address"], [address],
      block: peak,
      nonce: 0,
      result_types: "uint"
    )
    |> case do
      nonce when is_integer(nonce) ->
        nonce

      :revert ->
        Logger.warning("Identity contract at #{DiodeClient.Base16.encode(id)} reverted")
        0

      {:error, _} = err ->
        err
    end
  end

  def get_account(shell, address, peak) do
    peak_index = Rlpx.bin2uint(peak["number"])
    address = Hash.to_address(address)
    [acc] = shell.cached_rpc([shell.prefix() <> "getaccount", peak_index, address])
    acc = Rlpx.list2map(acc)

    %DiodeClient.Account{
      nonce: Rlpx.bin2uint(acc["nonce"]),
      balance: Rlpx.bin2uint(acc["balance"]),
      storage_root: Rlpx.bin2addr(acc["storage_root"]),
      code_hash: acc["code"]
    }
  end

  def get_account_root(shell, address, peak) do
    peak_index = Rlpx.bin2uint(peak["number"])
    address = Hash.to_address(address)

    case shell.cached_rpc([shell.prefix() <> "getaccountroot", peak_index, address]) do
      nil -> nil
      [""] -> nil
      [root] -> root
    end
  end

  def get_account_values(shell, address, keys, peak)
      when is_list(keys) and (is_binary(address) or is_integer(address)) do
    peak_index = shell.peak_number(peak)
    address = Hash.to_address(address)

    Enum.chunk_every(keys, 100)
    |> Enum.flat_map(fn chunk ->
      do_get_account_values(shell, peak_index, address, chunk)
    end)
  end

  defp do_get_account_values(shell, peak_index, address, keys)
       when is_list(keys) and is_binary(address) do
    values = shell.cached_rpc([shell.prefix() <> "getaccountvalues", peak_index, address | keys])

    case values do
      {:error, message} ->
        Logger.debug(
          "getaccountvalues #{inspect({peak_index, address, keys})} produced error #{inspect(message)}"
        )

        raise "getaccountvalues #{inspect({peak_index, address, keys})} produced error #{inspect(message)}"

      [values] ->
        # Diode L1 can differentiate between unset (empty) values and all zero
        # values -- this is not the case for EVM chains (e.g. Base). So to make signup name checks
        # succeed here we're checking that the value is not all zero.

        Enum.map(values, fn value ->
          if value == <<0::unsigned-size(256)>> do
            :undefined
          else
            value
          end
        end)
    end
  end

  def identity_address(shell, opts) do
    identity =
      opts[:identity] ||
        raise "Missing :identity parameter, define or use DiodeClient.Contracts.Factory.identity_address(#{inspect(shell)})"

    if !is_binary(identity) or byte_size(identity) != 20 do
      raise "Invalid :identity parameter, should be a 20 byte public address"
    end

    identity
  end
end
