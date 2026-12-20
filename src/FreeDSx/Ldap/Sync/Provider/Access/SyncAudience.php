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

namespace FreeDSx\Ldap\Sync\Provider\Access;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Admission\SearchResultGate;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\AttributeProjection;
use FreeDSx\Ldap\Server\Token\NodeToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;

/**
 * The identity a sync runs as and what it is sent: a faithful copy for a node, else what its search returns.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SyncAudience
{
    private function __construct(
        public TokenInterface $token,
        private AttributeProjection|SearchResultGate $content,
        public CredentialWithholdingInterface $credentials,
    ) {}

    /**
     * A node of the topology, sent each visible entry whole but for the selection and the credentials it is denied.
     */
    public static function node(
        TokenInterface $token,
        AttributeProjection $projection,
        CredentialWithholdingInterface $credentials,
    ): self {
        return new self(
            $token,
            $projection,
            $credentials,
        );
    }

    /**
     * Any other identity, sent what a search by it returns.
     */
    public static function searcher(
        TokenInterface $token,
        SearchResultGate $gate,
    ): self {
        return new self(
            $token,
            $gate,
            new NoCredentialWithholding(),
        );
    }

    /**
     * Whether the identity is sent what its own search returns rather than the faithful copy a node is sent.
     */
    public static function isAclRestricted(TokenInterface $token): bool
    {
        return !$token instanceof NodeToken;
    }

    /**
     * The entry as sent, or null when the identity may not see it or it stops matching once stripped.
     *
     * @throws OperationException when the credentials a node may be sent cannot be decided
     */
    public function admit(Entry $entry): ?Entry
    {
        if ($this->content instanceof SearchResultGate) {
            return $this->content->admit($entry);
        }

        // The member sets are keyed by an entryUUID a selection may leave out.
        return $this->credentials->withheldFrom(
            $this->content->project($entry),
            $entry->getUuid(),
        );
    }

    /**
     * Whether the entry would be sent, judged as its search would judge it.
     */
    public function admits(Entry $entry): bool
    {
        return !$this->content instanceof SearchResultGate || $this->content->admit($entry) !== null;
    }
}
