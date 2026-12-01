#!/usr/bin/env bash
# Lab-only certificates for the TwinProof demo.  Run once on any Linux machine with openssl
# (normally via lab/make_lab_bundle.sh on the UNO Q).  Re-running replaces them: then reinstall the Pis.
#
#   lab-ca      "TwinProof Lab CA"            -> trusted by the canary (copied to the UNO Q)
#   lab-radius  CN=radius.twinproof.lab       -> signed by lab-ca, used by the trusted APs' EAP server
#   rogue-ca    "TwinProof Lab CA" (same name, different key!)
#   rogue-radius CN=radius.twinproof.lab      -> signed by rogue-ca, used by the impostor
#
# The impostor's certificate copies every *name* of the real one.  Only the key differs, which is
# exactly what the canary's pinned SHA-256 and CA validation detect.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p out && cd out
DAYS=825
SUBJ_CA="/C=IN/O=TwinProof Lab/CN=TwinProof Lab CA"
SUBJ_SRV="/C=IN/O=TwinProof Lab/CN=radius.twinproof.lab"
cat > ext.cnf <<EOF
[tp_srv]
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:radius.twinproof.lab
EOF
for P in lab rogue; do
  openssl req -x509 -newkey rsa:2048 -nodes -days $DAYS -subj "$SUBJ_CA" -keyout $P-ca.key -out $P-ca.pem \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
  openssl req -newkey rsa:2048 -nodes -subj "$SUBJ_SRV" -keyout $P-radius.key -out $P-radius.csr
  openssl x509 -req -in $P-radius.csr -CA $P-ca.pem -CAkey $P-ca.key -CAcreateserial -days $DAYS \
    -extfile ext.cnf -extensions tp_srv -out $P-radius.pem
done
chmod 600 *.key
# Send the chain (server + CA) so every client sees the issuer at once; the pin covers the server cert only.
for P in lab rogue; do cat $P-ca.pem >> $P-radius.pem; done
LAB_SHA=$(openssl x509 -in lab-radius.pem -outform DER | sha256sum | cut -d' ' -f1)
ROGUE_SHA=$(openssl x509 -in rogue-radius.pem -outform DER | sha256sum | cut -d' ' -f1)
echo "$LAB_SHA" > lab-radius.sha256
echo
echo "Lab RADIUS certificate SHA-256 (pin this in /etc/twinproof/twinproof.yaml -> server_cert_sha256):"
echo "  $LAB_SHA"
echo "Rogue certificate SHA-256 (for the record; the impostor uses it):"
echo "  $ROGUE_SHA"
echo
echo "Copy lab-ca.pem to the UNO Q: /etc/twinproof/certs/lab-ca.pem"
