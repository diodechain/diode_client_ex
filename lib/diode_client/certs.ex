defmodule DiodeClient.Certs do
  @moduledoc false
  alias DiodeClient.Secp256k1

  def extract(socket) do
    {:ok, id} = extract_safe(socket)
    id
  end

  def extract_safe(socket) do
    with {:ok, cert} <- :ssl.peercert(socket) do
      {:ok, id_from_der(cert)}
    end
  rescue
    e -> {:error, {:invalid_cert, Exception.message(e)}}
  catch
    :exit, reason -> {:error, {:invalid_cert, reason}}
  end

  def id_from_file(filename) do
    pem = :public_key.pem_decode(File.read!(filename))
    cert = :proplists.lookup(:Certificate, pem)
    der_cert = :erlang.element(2, cert)
    id_from_der(der_cert)
  end

  def id_from_der(der_encoded_cert) when is_binary(der_encoded_cert) do
    :public_key.pkix_decode_cert(der_encoded_cert, :otp)
    |> id_from_der()
  end

  def id_from_der(cert) do
    getfield(cert, :OTPCertificate, :tbsCertificate)
    |> getfield(:OTPTBSCertificate, :subjectPublicKeyInfo)
    |> getfield(:OTPSubjectPublicKeyInfo, :subjectPublicKey)
    |> getfield(:ECPoint, :point)
    |> Secp256k1.compress_public()
  end

  @spec getfield(any(), atom(), atom()) :: any()
  def getfield(record, type, fieldname) do
    record_def = extract_record(type)
    Keyword.get(keywords(record_def, record), fieldname)
  end

  @types [:OTPCertificate, :OTPTBSCertificate, :OTPSubjectPublicKeyInfo, :ECPoint, :ECPrivateKey]
  for type <- @types do
    record = Record.extract(type, from_lib: "public_key/include/public_key.hrl")

    def extract_record(unquote(type)), do: unquote(Macro.escape(record))
  end

  @spec keywords([any()], any()) :: keyword()
  def keywords(record_def, record) do
    zip = Enum.zip([record_def, :lists.seq(1, length(record_def))])

    Keyword.new(zip, fn {{key, _default}, idx} ->
      {key, elem(record, idx)}
    end)
  end

  def private_from_file(filename) do
    pem = :public_key.pem_decode(File.read!(filename))
    cert = :proplists.lookup(:PrivateKeyInfo, pem)

    :public_key.der_decode(:PrivateKeyInfo, :erlang.element(2, cert))
    |> getfield(:ECPrivateKey, :privateKey)
  end
end
