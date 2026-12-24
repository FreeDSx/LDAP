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

namespace FreeDSx\Ldap\Server\PasswordPolicy;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\PasswordPolicyException;
use FreeDSx\Ldap\Exception\UnreadablePasswordPolicyException;
use FreeDSx\Ldap\Exception\UnreadableSubentryException;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeEntry;
use FreeDSx\Ldap\Server\Subentry\GoverningSubentryResolver;

use function array_map;
use function sprintf;
use function strlen;

/**
 * Locates the {@see PasswordPolicy} that governs a given user entry.
 *
 * Deliberately stateless: resolution runs once per operation.
 */
final readonly class PasswordPolicyResolver
{
    /**
     * @param ?GoverningSubentryResolver $subentries Null when subentry-based policy is not enabled.
     */
    public function __construct(
        private ReadBackendInterface $backend,
        private ?Dn $defaultPolicyDn,
        private ?PasswordPolicy $inMemoryFallback,
        private ?GoverningSubentryResolver $subentries = null,
    ) {}

    /**
     * The policy an entry is held to, or null when none governs it.
     *
     * @throws UnreadablePasswordPolicyException when the governing policy entry is not a usable policy.
     * @throws OperationException
     */
    public function resolveFor(Entry $user): ?PasswordPolicy
    {
        return $this->governing($user)->policy
            ?? $this->inMemoryFallback;
    }

    /**
     * The policy entry governing an entry, usable or not, or null when none in the directory does.
     *
     * @throws OperationException
     */
    public function governingDn(Entry $user): ?Dn
    {
        try {
            return $this->governing($user)?->dn;
        } catch (UnreadablePasswordPolicyException $e) {
            return $e->getPolicyDn();
        }
    }

    /**
     * The policy for a bind name that names no entry, from the subentries covering its position before the default.
     *
     * @throws OperationException
     */
    public function resolveForUnknownName(string $name): ?PasswordPolicy
    {
        try {
            $governing = $this->fromPosition($name)
                ?? $this->fromDefaultDn();

            return $governing->policy
                ?? $this->inMemoryFallback;
        } catch (UnreadablePasswordPolicyException) {
            // An unusable policy waits what an account under one waits.
            return $this->resolveDefault();
        }
    }

    /**
     * The server-wide default policy, for a bind with no entry or no usable policy in hand.
     *
     * @throws OperationException
     */
    public function resolveDefault(): ?PasswordPolicy
    {
        try {
            return $this->fromDefaultDn()->policy
                ?? $this->inMemoryFallback;
        } catch (UnreadablePasswordPolicyException) {
            // An unknown name waits nothing, as an account under an unusable default is refused without a delay.
            return null;
        }
    }

    /**
     * Whether the entry is one a bind is held to as a policy, whatever its policy values.
     */
    public static function isPolicy(Entry $entry): bool
    {
        return $entry
            ->get(AttributeTypeOid::NAME_OBJECT_CLASS)
            ?->has(
                PasswordPolicyOid::NAME_PWD_POLICY,
                caseSensitive: false,
            ) === true;
    }

    /**
     * The manager and nodes have their own policies; otherwise an assigned one outranks a subentry, and that the default.
     *
     * @throws UnreadablePasswordPolicyException
     * @throws OperationException
     */
    private function governing(Entry $user): ?GoverningPolicy
    {
        return $this->fromSystemPolicy($user->getDn())
            ?? $this->fromAssignment($user)
            ?? $this->fromSubtreePolicy($user)
            ?? $this->fromDefaultDn();
    }

    /**
     * Decided by the DN of the manager or a node, leaving no pointer on its entry to be missing or dangling.
     *
     * @throws UnreadablePasswordPolicyException
     * @throws OperationException
     */
    private function fromSystemPolicy(Dn $dn): ?GoverningPolicy
    {
        return match (true) {
            ConfigDn::Manager->dn()->equals($dn) => $this->loadFromDit(ConfigDn::ManagerPolicy->dn()),
            NodeEntry::isNode($dn) => $this->loadFromDit(ConfigDn::NodePolicy->dn()),
            default => null,
        };
    }

    /**
     * @throws UnreadablePasswordPolicyException
     * @throws OperationException
     */
    private function fromAssignment(Entry $user): ?GoverningPolicy
    {
        // Only the untagged attribute names the policy, as an attribute option names a separate attribute.
        $value = $user
            ->get(
                PasswordPolicyOid::NAME_FREEDSX_PASSWORD_POLICY,
                true,
            )
            ?->firstValue();

        if ($value === null || $value === '') {
            return null;
        }

        return $this->loadFromDit(new Dn($value));
    }

    /**
     * The nearest governing subentry carrying a policy.
     *
     * @throws UnreadablePasswordPolicyException
     * @throws OperationException
     */
    private function fromSubtreePolicy(Entry $user): ?GoverningPolicy
    {
        if ($this->subentries === null) {
            return null;
        }

        try {
            $covering = $this->subentries->nearest(
                $user,
                PasswordPolicyOid::NAME_PWD_POLICY,
            );
        } catch (UnreadableSubentryException $e) {
            self::unreadableSubentry($e);
        }

        return self::nearestPolicy($covering);
    }

    /**
     * The system policy or the nearest governing subentry policy for an entry at the named DN.
     *
     * @throws UnreadablePasswordPolicyException
     * @throws OperationException
     */
    private function fromPosition(string $name): ?GoverningPolicy
    {
        if (strlen($name) > Dn::MAX_LENGTH || !Dn::isValid($name)) {
            return null;
        }
        $dn = new Dn($name);

        return $this->fromSystemPolicy($dn)
            ?? $this->fromCoveringSubentry($dn);
    }

    /**
     * @throws UnreadablePasswordPolicyException
     * @throws OperationException
     */
    private function fromCoveringSubentry(Dn $dn): ?GoverningPolicy
    {
        if ($this->subentries === null) {
            return null;
        }

        try {
            $covering = $this->subentries->nearestForName(
                $dn,
                PasswordPolicyOid::NAME_PWD_POLICY,
            );
        } catch (UnreadableSubentryException $e) {
            self::unreadableSubentry($e);
        }

        return self::nearestPolicy($covering);
    }

    /**
     * Every covering policy is decoded, as an unreadable one could be the one that applies.
     *
     * @param list<Entry> $covering
     *
     * @throws UnreadablePasswordPolicyException
     */
    private static function nearestPolicy(array $covering): ?GoverningPolicy
    {
        $policies = array_map(
            self::decode(...),
            $covering,
        );

        return $policies[0] ?? null;
    }

    /**
     * A specification that cannot be parsed leaves the governing policy unknown.
     *
     * @throws UnreadablePasswordPolicyException
     */
    private static function unreadableSubentry(UnreadableSubentryException $e): never
    {
        throw new UnreadablePasswordPolicyException(
            $e->getSubentryDn(),
            $e,
        );
    }

    /**
     * @throws UnreadablePasswordPolicyException
     * @throws OperationException
     */
    private function fromDefaultDn(): ?GoverningPolicy
    {
        if ($this->defaultPolicyDn === null) {
            return null;
        }

        return $this->loadFromDit($this->defaultPolicyDn);
    }

    /**
     * A named entry that is not a policy fails closed rather than leaving the entry ungoverned.
     *
     * @throws UnreadablePasswordPolicyException
     * @throws OperationException
     */
    private function loadFromDit(Dn $dn): ?GoverningPolicy
    {
        $entry = $this->backend->get($dn);
        if ($entry === null) {
            return null;
        }

        if (!self::isPolicy($entry)) {
            throw new UnreadablePasswordPolicyException(
                $entry->getDn(),
                new PasswordPolicyException(sprintf(
                    'The entry "%s" is not a pwdPolicy entry.',
                    $entry->getDn()->toString(),
                )),
            );
        }

        return self::decode($entry);
    }

    /**
     * @throws UnreadablePasswordPolicyException
     */
    private static function decode(Entry $entry): GoverningPolicy
    {
        try {
            return new GoverningPolicy(
                $entry->getDn(),
                PasswordPolicy::fromEntry($entry),
            );
        } catch (PasswordPolicyException $e) {
            throw new UnreadablePasswordPolicyException(
                $entry->getDn(),
                $e,
            );
        }
    }
}
