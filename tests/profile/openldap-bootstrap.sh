#!/usr/bin/env bash

# Minimal vanilla slapd bootstrap for the bench profile container.

set -e

DATA="/var/lib/ldap"
RUN="/var/run/slapd"
CONF="/tmp/slapd.conf"
CONFIG_DIR="/etc/ldap/slapd.d"

mkdir -p "$RUN" "$DATA" "$CONFIG_DIR"

ROOTPW=$(slappasswd -s 'P@ssword12345' -h '{SSHA}')

# Production serves LDAPS with the mounted test certificate, audits every write and records every bind's outcome.
FEATURES="${OPENLDAP_FEATURES:-baseline}"
LISTEN="ldap:///"
PRODUCTION_GLOBAL=""
PRODUCTION_DATABASE=""
POLICY_ENTRIES=""

if [[ "$FEATURES" == "production" ]]; then
    LISTEN="ldap:/// ldaps:///"
    PRODUCTION_GLOBAL="moduleload      ppolicy
moduleload      auditlog
TLSCertificateFile    /certs/server.crt
TLSCertificateKeyFile /certs/server.key"
    # Failures are recorded but never lock an account; lastbind stamps at most once a second.
    PRODUCTION_DATABASE="lastbind        on

overlay         ppolicy
ppolicy_default \"cn=default,ou=policies,dc=example,dc=com\"

overlay         auditlog
auditlog        /var/lib/ldap/audit.ldif"
    POLICY_ENTRIES="
dn: ou=policies,dc=example,dc=com
objectClass: organizationalUnit
ou: policies

dn: cn=default,ou=policies,dc=example,dc=com
objectClass: device
objectClass: pwdPolicy
cn: default
pwdAttribute: userPassword
pwdLockout: FALSE
pwdMaxFailure: 0
pwdMaxRecordedFailure: 16"
fi

cat > "$CONF" <<EOF
include         /usr/local/etc/openldap/schema/core.schema
include         /usr/local/etc/openldap/schema/cosine.schema
include         /usr/local/etc/openldap/schema/inetorgperson.schema
include         /usr/local/etc/openldap/schema/nis.schema

pidfile         /var/run/slapd/slapd.pid
argsfile        /var/run/slapd/slapd.args

modulepath      /usr/local/libexec/openldap
moduleload      memberof
moduleload      sssvlv
# The module's defaults hash with argon2id at 7 MiB, 5 passes and 1 lane.
moduleload      argon2
password-hash   {ARGON2}
${PRODUCTION_GLOBAL}

loglevel        none

# The admin manages cn=config, where access rules can be changed at runtime.
database        config
access to *
        by dn.exact="cn=admin,dc=example,dc=com" manage
        by * none

database        mdb
suffix          "dc=example,dc=com"
rootdn          "cn=admin,dc=example,dc=com"
rootpw          ${ROOTPW}

directory       /var/lib/ldap
maxsize         1073741824

# The bench administrator runs as free of limits as the rootdn and the FreeDSx side.
limits          group/groupOfNames/member="cn=bench-admins,dc=example,dc=com" size=unlimited time=unlimited

index           objectClass             eq
index           cn,sn,uid,mail          eq,sub
index           ou                      eq
index           member,memberOf         eq

# Maintains memberOf, which a membership comparison has no meaning without.
overlay              memberof
memberof-group-oc    groupOfNames
memberof-member-ad   member
memberof-memberof-ad memberOf
memberof-dangling    ignore
memberof-refint      TRUE

# Answers server-side sort and VLV, as the other servers do without an overlay.
overlay              sssvlv
# Each bench connection holds its view open, and the default cap is half the server's threads.
sssvlv-max           256

${PRODUCTION_DATABASE}

# The bench runs as a member of bench-admins rather than the rootdn and is held to these rules like the other sides.
access to attrs=userPassword
        by self write
        by anonymous auth
        by * none
access to *
        by group.exact="cn=bench-admins,dc=example,dc=com" write
        by self write
        by * read
EOF

cat > /tmp/base.ldif <<EOF
dn: dc=example,dc=com
objectClass: top
objectClass: domain
dc: example
${POLICY_ENTRIES}
EOF

# Only an empty data directory is seeded with the base entry, before the config conversion opens the database.
if [[ ! -f "$DATA/data.mdb" ]]; then
    slapadd -f "$CONF" -l /tmp/base.ldif
fi

# An existing config directory is kept along with any changes made through cn=config.
if [[ ! -f "$CONFIG_DIR/cn=config.ldif" ]]; then
    slaptest -f "$CONF" -F "$CONFIG_DIR"
fi

chown -R openldap:openldap "$DATA" "$RUN" "$CONFIG_DIR"

exec /usr/local/libexec/slapd \
    -d 0 \
    -u openldap \
    -g openldap \
    -F "$CONFIG_DIR" \
    -h "$LISTEN"
