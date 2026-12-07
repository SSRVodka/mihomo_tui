#!/bin/bash
KEY_NAME=mihomoui.key
CSR_NAME=mihomoui.csr
CERT_NAME=mihomoui.crt
EXT_NAME=v3.ext
EXPIRE=365
DOMAIN=127.0.0.1
ALT_DOMAIN_LIST="IP:127.0.0.1"
openssl genrsa -out $KEY_NAME 2048
openssl req -new -key $KEY_NAME -out $CSR_NAME -subj "/C=CN/ST=City/L=Location/O=Company/CN=$DOMAIN"
openssl x509 -req -in $CSR_NAME -signkey $KEY_NAME -out $CERT_NAME -days $EXPIRE
echo """\
authorityKeyIdentifier=keyid,issuer
basicConstraints=CA:FALSE
keyUsage=digitalSignature,nonRepudiation,keyEncipherment,dataEncipherment
subjectAltName=IP:$DOMAIN,$ALT_DOMAIN_LIST
""" > $EXT_NAME
openssl x509 -req -in $CSR_NAME -signkey $KEY_NAME -out $CERT_NAME -days $EXPIRE -extfile $EXT_NAME

mkdir -p cert
mv $KEY_NAME $CSR_NAME $CERT_NAME $EXT_NAME cert
