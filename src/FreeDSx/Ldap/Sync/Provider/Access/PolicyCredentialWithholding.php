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
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialAttributes;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicy;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyEvaluator;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\NodeCredentialPolicies;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\ResolvedCredentialPolicy;
use FreeDSx\Ldap\Server\Config\Replication\NodeId;
use Throwable;

use function array_filter;
use function array_values;
use function count;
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

    /**
     * @var array<string, bool> Whether each attribute name, lower-cased, names a credential.
     */
    private array $credentialNames = [];

    /**
     * @param Dn $base The base the node syncs, which bounds what its copy can resolve.
     *
     * @throws OperationException when the node's policy cannot be read
     */
    public function __construct(
        private readonly CredentialPolicyEvaluator $evaluator,
        private readonly NodeCredentialPolicies $policies,
        private readonly Schema $schema,
        private readonly NodeId $node,
        private readonly Dn $base,
    ) {
        $this->generation = $this->evaluator->administratorsGeneration();
        $this->policy = $this->read();
        $this->resolved = $this->resolve($this->policy);
    }

    public function withheldFrom(Entry $entry): Entry
    {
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
        );

        if ($decision->isAllowed()) {
            return $entry;
        }
        // Sending the entry without its credentials would have the node drop ones it may hold.
        if ($decision->isUndecided()) {
            self::failUnavailable();
        }

        return Entry::raw(
            $entry->getDn(),
            $kept,
        );
    }

    public function marker(): string
    {
        return self::MARKER . $this->policy->digest();
    }

    public function isAccessReloaded(): bool
    {
        return $this->evaluator->administratorsGeneration() !== $this->generation;
    }

    public function isPolicyChanged(): bool
    {
        $policy = $this->read();

        if ($policy->digest() !== $this->policy->digest()) {
            return true;
        }
        // The groups and subtrees it names may have changed though the policy did not.
        $this->resolved = $this->resolve($policy);

        return false;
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
            self::failUnavailable($e);
        }
    }

    /**
     * @throws OperationException
     */
    private function resolve(CredentialPolicy $policy): ResolvedCredentialPolicy
    {
        try {
            return $this->evaluator->resolve(
                $policy,
                $this->base,
            );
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
