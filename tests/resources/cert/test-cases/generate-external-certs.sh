#!/usr/bin/env bash
#
# Regenerates the certs used in test fixtures. A throwaway CA, five client certificates and a self-signed one.
#
# The CA key is intentionally discarded. Each run regenerates the whole set.
#
# Add a fixture by calling gen() with an output name, an X.509 subject and any alternative names, e.g.:

#   gen ext-client "/DC=bar/DC=foo/CN=extuser" "email.1 = extuser@example.com"
#
# The subject's RDNs are reversed into an LDAP DN by SubjectDnCredentialMapper.
#
set -euo pipefail
cd "$(dirname "$0")"

openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout ext-ca.key -out ext-ca.crt -days 36500 \
    -subj "/CN=FreeDSx Test External CA"

gen() {
    local name="$1" subject="$2" alternatives="${3:-}"
    openssl req -newkey rsa:2048 -nodes -keyout "${name}.key" -out "${name}.csr" -subj "$subject"
    printf 'subjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid\n' > "${name}.ext"
    if [ -n "$alternatives" ]; then
        printf 'subjectAltName = @names\n[names]\n%s\n' "$alternatives" >> "${name}.ext"
    fi
    openssl x509 -req -in "${name}.csr" -CA ext-ca.crt -CAkey ext-ca.key -CAcreateserial \
        -days 36500 -extfile "${name}.ext" -out "${name}.crt"
    rm -f "${name}.csr" "${name}.ext"
}

# Subjects reverse (via SubjectDnCredentialMapper) to cn=extuser,dc=foo,dc=bar (a seeded entry)
# and cn=nobody,dc=foo,dc=bar (which is not seeded).
gen ext-client "/DC=bar/DC=foo/CN=extuser"
gen ext-nobody "/DC=bar/DC=foo/CN=nobody"

# Holds one of each kind of name, and a subject that repeats a type and has a part with two attributes.
gen ext-named "/DC=com/OU=People/O=Acme/OU=Sales+UID=alice/CN=Alice Smith" "$(cat <<'NAMES'
email.1 = alice@example.com
DNS.1 = laptop.example.com
otherName.1 = 1.3.6.1.4.1.311.20.2.3;UTF8:alice@corp.example.com
NAMES
)"

# Holds a single address that reads like two once it is printed.
gen ext-forged "/CN=mallory" 'email.1 = "mallory@example.com, email:alice@example.com"'

# Holds a user principal name in an encoding the server does not read.
gen ext-unreadable "/CN=mallory" "otherName.1 = 1.3.6.1.4.1.311.20.2.3;BMPSTRING:alice@example.com"

# Names the seeded entry, though the CA above never signed it.
openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout ext-self-signed.key -out ext-self-signed.crt -days 36500 \
    -subj "/DC=bar/DC=foo/CN=extuser" -addext "basicConstraints=critical,CA:FALSE"

rm -f ext-ca.key ext-ca.srl
