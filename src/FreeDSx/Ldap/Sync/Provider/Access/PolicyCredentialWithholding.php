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

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\CredentialPolicyUnavailableException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialAttributes;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicy;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyEvaluator;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyReason;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\NodeCredentialPolicies;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\ResolvedCredentialPolicy;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\JournalLapsedException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\OperationSignalledException;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Read\ChangeReadGuardInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\NoOperationSignal;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\OperationSignalInterface;
use FreeDSx\Ldap\Server\Config\Replication\NodeId;
use FreeDSx\Ldap\Sync\Provider\Access\CredentialGroups\GroupWatch;
use FreeDSx\Ldap\Sync\Provider\Access\CredentialGroups\WatchedGroups;
use FreeDSx\Ldap\Sync\Provider\Source\SyncReadGuard;
use Throwable;

use function array_filter;
use function array_values;
use function count;
use function max;
use function strtolower;

/**
 * Sends a read-only node the credentials of only the accounts its policy admits, as the node itself would decide.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class PolicyCredentialWithholding implements CredentialWithholdingInterface
{
    private const MARKER = 'policy:';

    private CredentialPolicy $policy;

    private ResolvedCredentialPolicy $resolved;

    private int $generation;

    private string $shape;

    private ?WatchedGroups $watched = null;

    /**
     * @var array<string, bool> Whether each attribute name, lower-cased, names a credential.
     */
    private array $credentialNames = [];

    /**
     * @param Dn $base The base the node syncs, which bounds what its copy can resolve.
     * @param bool $persists Whether the sync persists, deciding membership from member sets.
     *
     * @throws OperationException when the node's policy cannot be read
     */
    public function __construct(
        private readonly CredentialPolicyEvaluator $evaluator,
        private readonly NodeCredentialPolicies $policies,
        private readonly Schema $schema,
        private readonly NodeId $node,
        private readonly Dn $base,
        private readonly GroupWatch $groups,
        bool $persists,
    ) {
        // Taken first, as a reload while the administrators are listed must end the sync.
        $this->generation = $this->evaluator->administratorsGeneration();
        $this->policy = $this->read();

        // Before the resolve, as no decision may use a group newer than the sets.
        if ($persists) {
            $this->watched = $this->watchGroups(true);
        }
        $this->resolved = $this->resolve($this->policy);
        $this->shape = $this->resolved->shape();

        // A reload between the two reads leaves the sets on other administrators.
        if ($persists && $this->isAccessReloaded()) {
            self::failUnavailable();
        }
    }

    public function withheldFrom(
        Entry $entry,
        ?string $entryUuid = null,
    ): Entry {
        $attributes = $entry->getAttributes();
        $kept = array_values(array_filter(
            $attributes,
            fn(Attribute $attribute): bool => !$this->isCredential($attribute),
        ));

        if (count($kept) === count($attributes)) {
            return $entry;
        }

        $decision = $this->evaluator->decideHeld(
            $entry->getDn(),
            $this->resolved,
            $entryUuid,
        );

        if ($decision->isAllowed()) {
            return $entry;
        }
        // Sending the entry without its credentials would have the node drop ones it may hold.
        if ($decision->isUndecided()) {
            self::failUnavailable($decision->cause);
        }

        return Entry::raw(
            $entry->getDn(),
            $kept,
        );
    }

    public function marker(): string
    {
        // A deny group that stopped resolving leaves no record for a resume to find.
        return self::MARKER . $this->policy->digest() . ':' . $this->shape;
    }

    public function isAccessReloaded(): bool
    {
        return $this->evaluator->administratorsGeneration() !== $this->generation;
    }

    public function isPolicyReplaced(): bool
    {
        return $this->read()->digest() !== $this->policy->digest();
    }

    public function isResolutionChanged(): bool
    {
        $this->resolved = $this->resolve($this->policy);

        return $this->resolved->shape() !== $this->shape;
    }

    public function changedMembers(
        int $afterSeq,
        int $throughSeq,
        OperationSignalInterface $signal,
    ): array {
        $old = $this->watched;

        if ($old?->members === null) {
            return [];
        }
        $guard = new SyncReadGuard($signal);
        $isTouched = $this->isTouched(
            $old,
            $afterSeq,
            $throughSeq,
            $guard,
        );

        if (!$isTouched) {
            return [];
        }
        $this->watched = $this->watchGroups(
            true,
            $signal,
        );
        // The poll's own changes go out once, decided by who the groups hold now.
        $this->resolved = $this->resolved->withMembers($this->watched->members);

        return $this->groups->moved(
            $old,
            $this->watched,
            $throughSeq,
            $guard,
        );
    }

    public function areGroupsChanged(
        int $afterSeq,
        int $throughSeq,
        ChangeReadGuardInterface $guard,
    ): bool {
        // Read lazily, as a refresh alone never needs them.
        $this->watched ??= $this->watchGroups(false);

        return $this->isTouched(
            $this->watched,
            $afterSeq,
            $throughSeq,
            $guard,
        );
    }

    /**
     * Read through the groups' own head too, as they already hold changes past the one given.
     *
     * @throws JournalLapsedException
     * @throws OperationSignalledException
     * @throws OperationException
     */
    private function isTouched(
        WatchedGroups $watched,
        int $afterSeq,
        int $throughSeq,
        ChangeReadGuardInterface $guard,
    ): bool {
        return $this->groups->isTouched(
            $watched,
            $afterSeq,
            max(
                $throughSeq,
                $watched->closedThrough,
            ),
            $guard,
        );
    }

    /**
     * Decided once per name, as each entry of a refresh carries much the same attributes.
     */
    private function isCredential(Attribute $attribute): bool
    {
        $name = strtolower($attribute->getName());

        return $this->credentialNames[$name] ??= CredentialAttributes::isCredential(
            $name,
            $this->schema,
        );
    }

    /**
     * @throws OperationException
     */
    private function read(): CredentialPolicy
    {
        try {
            return $this->policies->read($this->node);
        } catch (CredentialPolicyUnavailableException $e) {
            // A node removed since its last check is refused until its next request ends the session.
            if ($e->reason === CredentialPolicyReason::OwnNodeMissing) {
                throw new OperationException(
                    AccessControlInterface::ACCESS_DENIED,
                    ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                    $e,
                );
            }

            self::failUnavailable($e);
        }
    }

    /**
     * @throws OperationException
     */
    private function resolve(CredentialPolicy $policy): ResolvedCredentialPolicy
    {
        try {
            $resolved = $this->evaluator->resolve(
                $policy,
                $this->base,
            );
        } catch (Throwable $e) {
            self::failUnavailable($e);
        }

        return $resolved->withMembers($this->watched?->members);
    }

    /**
     * @throws OperationException
     * @throws OperationSignalledException
     */
    private function watchGroups(
        bool $withMembers,
        OperationSignalInterface $signal = new NoOperationSignal(),
    ): WatchedGroups {
        try {
            return $this->groups->watch(
                $this->policy,
                $this->base,
                $withMembers,
                $signal,
            );
        } catch (OperationSignalledException $e) {
            throw $e;
        } catch (Throwable $e) {
            self::failUnavailable($e);
        }
    }

    /**
     * @throws OperationException
     */
    private static function failUnavailable(?Throwable $previous = null): never
    {
        throw new OperationException(
            'The credentials a node may be sent could not be decided.',
            ResultCode::UNAVAILABLE,
            $previous,
        );
    }
}
