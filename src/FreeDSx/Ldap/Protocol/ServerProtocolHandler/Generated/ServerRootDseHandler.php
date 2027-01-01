<?php

declare(strict_types=1);

/**
 * This file is part of the FreeDSx LDAP package.
 *
 * (c) Chad Sikorra <Chad.Sikorra@gmail.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace FreeDSx\Ldap\Protocol\ServerProtocolHandler\Generated;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Protocol\Bind\Sasl\OfferedSaslMechanisms;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseStream;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\ServerProtocolHandlerInterface;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Schema\Definition\ObjectClassOid;
use FreeDSx\Ldap\Server\GeneratedEntry;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use FreeDSx\Ldap\ServerOptions;

/**
 * Handles RootDSE based search requests.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ServerRootDseHandler implements ServerProtocolHandlerInterface
{
    /**
     * RFC 3673 §3 — return all operational attributes via the "+" attribute description.
     */
    private const FEATURE_OID_ALL_OPERATIONAL_ATTRS = '1.3.6.1.4.1.4203.1.5.1';

    /**
     * RFC 4526 — absolute True ("(&)") and False ("(|)") filters.
     */
    private const FEATURE_OID_ABSOLUTE_TRUE_FALSE_FILTERS = '1.3.6.1.4.1.4203.1.5.3';

    public function __construct(
        private readonly ServerOptions $options,
        private readonly GeneratedEntryResponder $responder,
        private readonly NamingContextRegistry $namingContexts,
        private readonly OfferedSaslMechanisms $saslMechanisms = new OfferedSaslMechanisms(),
        private readonly bool $supportsSync = false,
    ) {}

    public function handleRequest(
        LdapMessageRequest $message,
        TokenInterface $token,
    ): ResponseStream {
        $entry = Entry::fromArray('', [
            // Clients discover the Root DSE with the "(objectClass=*)" filter of RFC 4512 section 5.1.
            'objectClass' => [ObjectClassOid::NAME_TOP],
            // A context the server owns for its own state is not published as user data.
            'namingContexts' => array_map(
                static fn(Dn $dn): string => $dn->toString(),
                $this->namingContexts->userSuffixes(),
            ),
            'subschemaSubentry' => [GeneratedEntry::Subschema->value],
            'supportedControl' => [
                Control::OID_PAGING,
                Control::OID_SORTING,
                Control::OID_VLV,
                Control::OID_RELAX_RULES,
                Control::OID_PROXY_AUTHORIZATION,
                Control::OID_MANAGE_DSA_IT,
                Control::OID_ASSERTION,
                Control::OID_PRE_READ,
                Control::OID_POST_READ,
                Control::OID_SUBTREE_DELETE,
                Control::OID_SUBENTRIES,
                Control::OID_PWD_POLICY,
            ],
            'supportedExtension' => [
                ExtendedRequest::OID_WHOAMI,
                ExtendedRequest::OID_PWD_MODIFY,
                ExtendedRequest::OID_CANCEL,
            ],
            'supportedFeatures' => [
                self::FEATURE_OID_ALL_OPERATIONAL_ATTRS,
                self::FEATURE_OID_ABSOLUTE_TRUE_FALSE_FILTERS,
            ],
            'supportedLDAPVersion' => ['3'],
            'vendorName' => $this->options->getDseVendorName(),
        ]);
        if ($this->supportsSync) {
            $entry->add(
                'supportedControl',
                Control::OID_SYNC_REQUEST,
                Control::OID_SYNC_SCHEMA,
            );
            $entry->add(
                'supportedExtension',
                ExtendedRequest::OID_PPOLICY_STATE_FORWARD,
            );
        }
        if ($this->options->getNetworkConfig()->getSslCert()) {
            $entry->add(
                'supportedExtension',
                ExtendedRequest::OID_START_TLS,
            );
        }
        if ($this->options->getDseVendorVersion()) {
            $entry->set('vendorVersion', (string) $this->options->getDseVendorVersion());
        }
        if (!$this->saslMechanisms->isEmpty()) {
            $entry->set(
                'supportedSaslMechanisms',
                ...$this->saslMechanisms->names(),
            );
        }
        if ($this->options->getDseAltServer()) {
            $entry->set('altServer', (string) $this->options->getDseAltServer());
        }

        // Every attribute here is operational, so "+" is the only wildcard that selects them (RFC 4512 section 5.1).
        return $this->responder->respondWith(
            $message,
            $entry,
            $token,
        );
    }
}
