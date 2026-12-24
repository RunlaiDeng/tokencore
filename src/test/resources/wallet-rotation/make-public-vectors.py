"""Offline public scalar-one and RFC8032 test seed. No actual accounts or transfers."""
import hashlib,base64,json,sys
A='123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
def b58(b):
    n=int.from_bytes(b,'big');out=''
    while n:
        n,r=divmod(n,58);out=A[r]+out
    return '1'*(len(b)-len(b.lstrip(b'\0')))+out
def check(b):
    return b58(b+hashlib.sha256(hashlib.sha256(b).digest()).digest()[:4])
def h160(b):
    return hashlib.new('ripemd160',hashlib.sha256(b).digest()).digest()
secret=bytes.fromhex('00'*31+'01')
# SEC 2 secp256k1 generator (scalar one); no SDK address generation.
compressed=bytes.fromhex('0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798')
uncompressed=bytes.fromhex('0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8')
evm='7e5f4552091a69125d5dfcb7b8c2659029395bdf'  # scalar-one EVM address, already independently verified SDK
payload=hashlib.blake2b(uncompressed,digest_size=20).digest()
checksum=hashlib.blake2b(b'\x01'+payload,digest_size=4).digest()
file='f1'+base64.b32encode(payload+checksum).decode().lower()
sol_seed='9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60'
# RFC 8032 section 7.1 TEST 1 public key.
sol_pub=bytes.fromhex('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a')
rows=[]
def row(label,chain,key,address,network='MAINNET',wif=False,nested=False,stored=None,version=3):
    rows.append(dict(label=label,chain=chain,key=key,address=address,network=network,wif=wif,nested=nested,
                     stored=address if stored is None else stored,version=version))
row('eth','ETHEREUM',secret.hex(),evm)
row('eth-v1','ETHEREUM',secret.hex(),evm,version=1)
row('eth-v1-scrypt','ETHEREUM',secret.hex(),evm,version=1)
row('eth-legacy-spelling','ETHEREUM',secret.hex(),evm,stored='0X'+evm.upper())
row('eth-erc55','ETHEREUM',secret.hex(),evm,stored='0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf')
tron=check(bytes.fromhex('41'+evm))
row('tron','TRON',secret.hex(),tron)
row('tron-hex','TRON',secret.hex(),tron,stored='0x41'+evm.upper())
row('filecoin','FILECOIN',secret.hex(),file)
row('filecoin-unpadded','FILECOIN',secret.hex(),file,stored=file.rstrip('='))
row('filecoin-testnet-historical-f1','FILECOIN',secret.hex(),file,network='TESTNET')
row('filecoin-testnet-canonical','FILECOIN',secret.hex(),file,network='TESTNET',stored='t'+file[1:].rstrip('='))
row('solana','SOLANA',sol_seed,b58(sol_pub))
# Old bitcoinj-backed RC27 cannot generate WIF scalar-one records.
# For cross-artifact history only, use the pre-existing independent scalar-seven
# SEC2 point fixture rather than inventing old records or dropping WIF families.
if '--historical-wif' in sys.argv:
    old=json.load(open('src/test/resources/bitcoin/legacy-key-address-vectors.json'))
    v=next(v for v in old if v['key'].endswith('07') and v['net']=='mainnet')
    secret=bytes.fromhex(v['key'])
    compressed=bytes.fromhex(v['compressedPub'])
    uncompressed=bytes.fromhex(v['uncompressedPub'])
for label,chain,network,w,a,p in [
 ('btc-main','BITCOIN','MAINNET',128,0,5),('btc-test','BITCOIN','TESTNET',239,111,196),
 ('ltc','LITECOIN','MAINNET',176,48,None),('dash','DASH','MAINNET',204,76,None),
 ('doge','DOGECOIN','MAINNET',158,30,None),('bch','BITCOINCASH','MAINNET',128,0,None),
 ('bsv','BITCOINSV','MAINNET',128,0,None)]:
    for form,pub,tail in [('compressed',compressed,b'\x01'),('uncompressed',uncompressed,b'')]:
        row(label+'-'+form,chain,check(bytes([w])+secret+tail),check(bytes([a])+h160(pub)),network,True)
    if p is not None:
        row(label+'-nested',chain,check(bytes([w])+secret+b'\x01'),check(bytes([p])+h160(b'\0\x14'+h160(compressed))),network,True,True)
print(json.dumps({'vectors':rows},indent=2))
