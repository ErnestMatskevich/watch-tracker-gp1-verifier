"""Real OpenSSL verification with test-only ephemeral CA/leaf, no network."""
import base64
from datetime import datetime,timedelta,timezone
import subprocess

from cryptography import x509
from cryptography.hazmat.primitives import hashes
import pytest

from watch_tracker_gp1 import witness
from watch_tracker_gp1.gp1 import digest


def openssl(*args,cwd):
    r=subprocess.run(["openssl",*args],cwd=cwd,capture_output=True,timeout=15)
    assert r.returncode==0, r.stderr.decode(errors="replace")


@pytest.fixture
def local_tsa(tmp_path,monkeypatch):
    root=tmp_path
    openssl("req","-x509","-newkey","rsa:2048","-nodes","-keyout","ca.key","-out","ca.pem",
            "-days","2","-subj","/CN=Synthetic unit test CA",
            "-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign",cwd=root)
    (root/"extensions.cnf").write_text("basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,nonRepudiation\n"
        "extendedKeyUsage=critical,timeStamping\n")
    for name in ("tsa","other"):
        openssl("req","-newkey","rsa:2048","-nodes","-keyout",f"{name}.key","-out",f"{name}.csr",
                "-subj",f"/CN=Synthetic unit test {name}",cwd=root)
        openssl("x509","-req","-in",f"{name}.csr","-CA","ca.pem","-CAkey","ca.key","-CAcreateserial",
                "-out",f"{name}.pem","-days","2","-extfile","extensions.cnf",cwd=root)
    ca=(root/"ca.pem").read_bytes()
    tsa=(root/"tsa.pem").read_bytes()
    monkeypatch.setattr(witness,"CA_CERT_SHA256",
        x509.load_pem_x509_certificate(ca).fingerprint(hashes.SHA256()).hex())
    monkeypatch.setattr(witness,"TSA_CERT_SHA256",
        x509.load_pem_x509_certificate(tsa).fingerprint(hashes.SHA256()).hex())
    return root,ca,tsa


def test_rfc3161_verification_and_tampering(local_tsa):
    root,ca,tsa=local_tsa; raw=b'{"stage":"manifest","campaign":"synthetic"}'
    query=witness._files(raw,None,None,None,None,operation="query")
    (root/"request.tsq").write_bytes(query)
    openssl("ts","-reply","-queryfile","request.tsq","-signer","tsa.pem","-inkey","tsa.key",
            "-chain","ca.pem","-tspolicy","1.2.3.4.1","-out","response.tsr",cwd=root)
    reply=(root/"response.tsr").read_bytes()
    stamped=witness._files(raw,query,reply,ca,tsa,operation="verify")
    encode=lambda v:base64.b64encode(v).decode("ascii")
    receipt={"provider":witness.PROVIDER,"campaign":"synthetic","stage":"manifest","digest":digest(raw),
             "request_b64":encode(query),"response_b64":encode(reply),"ca_pem_b64":encode(ca),
             "tsa_pem_b64":encode(tsa),"gen_time":stamped.isoformat()}
    now=datetime.now(timezone.utc)
    window={"earliest":now-timedelta(seconds=30),"latest":now+timedelta(seconds=30),"now":now}
    assert witness.verify_receipt(receipt,raw,"synthetic","manifest",**window)==stamped
    with pytest.raises(ValueError,match="receipt_mismatch"):
        witness.verify_receipt(receipt,raw+b" ", "synthetic","manifest",**window)
    with pytest.raises(ValueError,match="out_of_bounds"):
        witness.verify_receipt(receipt,raw,"synthetic","manifest",**{**window,"latest":now-timedelta(seconds=2)})
    other_query=witness._files(raw,None,None,None,None,operation="query")
    with pytest.raises(ValueError,match="signature_or_imprint_invalid"):
        witness.verify_receipt(dict(receipt,request_b64=encode(other_query)),raw,"synthetic","manifest",**window)
    with pytest.raises(ValueError,match="certificate_pin_mismatch"):
        witness.verify_receipt(dict(receipt,tsa_pem_b64=encode(ca)),raw,"synthetic","manifest",**window)
    # A legitimate signature under a different timestamping leaf of the same
    # CA is rejected, including when its certificate is embedded in the token.
    openssl("ts","-reply","-queryfile","request.tsq","-signer","other.pem","-inkey","other.key",
            "-chain","ca.pem","-tspolicy","1.2.3.4.1","-out","other.tsr",cwd=root)
    openssl("ts","-verify","-in","other.tsr","-CAfile","ca.pem","-untrusted","other.pem",
            "-queryfile","request.tsq",cwd=root)
    with pytest.raises(ValueError,match="certificate_pin_mismatch"):
        witness._files(raw,query,(root/"other.tsr").read_bytes(),ca,tsa,operation="verify")
