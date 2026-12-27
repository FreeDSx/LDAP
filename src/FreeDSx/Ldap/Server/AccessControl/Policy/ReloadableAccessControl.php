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

namespace FreeDSx\Ldap\Server\AccessControl\Policy;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\SubjectEvaluationException;
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\AccessControl\BackendAwareInterface;
use FreeDSx\Ldap\Server\AccessControl\Read\ReadScopeInterface;
use FreeDSx\Ldap\Server\AccessControl\Read\ReloadableReadScope;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeAccess;
use FreeDSx\Ldap\Server\AccessControl\Rule\EntrylessRight;
use FreeDSx\Ldap\Server\AccessControl\Rule\RelocationAccess;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Config\Stored\AccessSettings;
use FreeDSx\Ldap\Server\GeneratedEntry;
use FreeDSx\Ldap\Server\Token\TokenInterface;

use function serialize;

/**
 * Decides with whichever policy was installed last.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class ReloadableAccessControl implements AccessControlInterface, BackendAwareInterface
{
    private ?ReadBackendInterface $backend = null;

    private int $generation = 0;

    /**
     * The generation the policy held was read for, behind the current one until the policy is read again.
     */
    private int $readGeneration = 0;

    private int $settingsRevision = 0;

    private bool $isRefusing = false;

    /**
     * @param AccessSettings|null $settings The stored settings the policy was built from, or null while unknown.
     * @param AccessPolicySourceInterface|null $source Where the same rules are read again with the settings stored then.
     */
    public function __construct(
        private AccessControlInterface $current,
        private ?AccessSettings $settings = new AccessSettings(),
        private ?AccessPolicySourceInterface $source = null,
    ) {}

    /**
     * Every later decision uses the new policy, including those of an operation already in progress (RFC 4513 §6.1).
     *
     * @param AccessSettings|null $settings The stored settings the policy was built from, or null while unknown.
     * @param AccessPolicySourceInterface|null $source Where the same rules are read again with the settings stored then.
     */
    public function replace(
        AccessControlInterface $policy,
        ?AccessSettings $settings = new AccessSettings(),
        ?AccessPolicySourceInterface $source = null,
    ): void {
        $this->install($policy);
        $this->source = $source;
        $this->readGeneration = ++$this->generation;

        // A loose comparison takes two node ids that read as the same number for one.
        if (serialize($settings) !== serialize($this->settings)) {
            $this->settings = $settings;
            $this->settingsRevision++;
        }
    }

    /**
     * Answers unavailable until another policy is installed.
     *
     * Note: The policy given still decides for the entries the server generates.
     *
     * @internal
     *
     * @param AccessPolicySourceInterface|null $source Where the same rules are read again with the settings stored then.
     */
    public function refuse(
        AccessControlInterface $policy,
        ?AccessPolicySourceInterface $source = null,
    ): void {
        $this->replace(
            $policy,
            null,
            $source,
        );
        $this->isRefusing = true;
    }

    /**
     * @internal
     *
     * @throws OperationException when the policy in force only decides for generated entries and the DN names none
     */
    public function assertDecides(?Dn $dn = null): void
    {
        if (!$this->isRefusing || GeneratedEntry::at($dn) !== null) {
            return;
        }

        throw new OperationException(
            'The access rules could not be read.',
            ResultCode::UNAVAILABLE,
        );
    }

    /**
     * Has the next decision read the settings the rules in force are combined with again.
     *
     * @internal
     */
    public function reread(): void
    {
        if ($this->source === null) {
            return;
        }

        $this->settings = null;
        $this->settingsRevision++;
        $this->follow($this->source);
    }

    /**
     * How many times the stored settings behind the policy have changed, or may have.
     *
     * @internal
     */
    public function settingsRevision(): int
    {
        return $this->settingsRevision;
    }

    /**
     * The next decision reads the policy from the source, which leaves this safe to call from a signal handler.
     *
     * @internal
     */
    public function follow(AccessPolicySourceInterface $source): void
    {
        $this->source = $source;
        $this->generation++;
    }

    /**
     * How many times the policy has been replaced. This tells a held read scope it is out of date.
     *
     * @internal
     */
    public function generation(): int
    {
        return $this->generation;
    }

    /**
     * The administrators of the policy installed now, read on every call so a reload applies at once.
     *
     * @internal
     *
     * @return list<SubjectMatcherInterface>
     *
     * @throws SubjectEvaluationException when the installed policy is not rule based and names no administrators
     * @throws OperationException when the policy cannot be read
     */
    public function administrators(): array
    {
        $policy = $this->policy();

        if (!$policy instanceof RuleBasedAccessControl) {
            throw new SubjectEvaluationException('The installed access control names no administrators.');
        }

        return $policy->administrators();
    }

    public function setBackend(ReadBackendInterface $backend): void
    {
        $this->backend = $backend;

        if ($this->current instanceof BackendAwareInterface) {
            $this->current->setBackend($backend);
        }
    }

    public function authorizeOperation(
        OperationType $operation,
        TokenInterface $token,
        Dn $dn,
    ): void {
        $this->decidingPolicy($dn)->authorizeOperation(
            $operation,
            $token,
            $dn,
        );
    }

    public function authorizeModify(
        TokenInterface $token,
        Dn $dn,
        array $attributes,
    ): void {
        $this->decidingPolicy()->authorizeModify(
            $token,
            $dn,
            $attributes,
        );
    }

    public function authorizeAttribute(
        TokenInterface $token,
        Dn $dn,
        string $attribute,
        AttributeAccess $access,
    ): void {
        $this->decidingPolicy()->authorizeAttribute(
            $token,
            $dn,
            $attribute,
            $access,
        );
    }

    public function authorizeRelocation(
        TokenInterface $token,
        Dn $container,
        RelocationAccess $direction,
    ): void {
        $this->decidingPolicy()->authorizeRelocation(
            $token,
            $container,
            $direction,
        );
    }

    public function authorizeControl(
        TokenInterface $token,
        Dn $dn,
        string $controlOid,
    ): void {
        $this->decidingPolicy()->authorizeControl(
            $token,
            $dn,
            $controlOid,
        );
    }

    public function authorizeExtendedOperation(
        TokenInterface $token,
        string $oid,
    ): void {
        $this->decidingPolicy()->authorizeExtendedOperation(
            $token,
            $oid,
        );
    }

    public function mayUseControl(
        TokenInterface $token,
        string $controlOid,
    ): bool {
        return $this->policy()->mayUseControl(
            $token,
            $controlOid,
        );
    }

    public function hasConfidentialAccess(
        TokenInterface $token,
        string $attribute,
    ): bool {
        return $this->policy()->hasConfidentialAccess(
            $token,
            $attribute,
        );
    }

    public function mayFilterOnAttribute(
        TokenInterface $token,
        string $attribute,
    ): bool {
        return $this->policy()->mayFilterOnAttribute(
            $token,
            $attribute,
        );
    }

    public function ruleBehind(
        EntrylessRight $right,
        TokenInterface $token,
        string $name,
    ): ?string {
        return $this->policy()->ruleBehind(
            $right,
            $token,
            $name,
        );
    }

    public function readScope(TokenInterface $token): ReadScopeInterface
    {
        // Taken first, as a change that arrives while the policy is read must leave the scope out of date.
        $generation = $this->generation;

        return new ReloadableReadScope(
            $this,
            $generation,
            $this->policy()->readScope($token),
        );
    }

    public function isEntryVisible(
        TokenInterface $token,
        Entry $entry,
    ): bool {
        return $this->decidingPolicy()->isEntryVisible(
            $token,
            $entry,
        );
    }

    /**
     * @throws OperationException when the policy cannot be read, or does not decide for the DN
     */
    private function decidingPolicy(?Dn $dn = null): AccessControlInterface
    {
        $policy = $this->policy();
        $this->assertDecides($dn);

        return $policy;
    }

    /**
     * The policy in force, read again first when it was changed since; a failed read leaves the next decision to retry.
     *
     * @throws OperationException when the policy cannot be read
     */
    private function policy(): AccessControlInterface
    {
        while ($this->source !== null && $this->readGeneration !== $this->generation) {
            $generation = $this->generation;
            $policy = $this->source->policy();

            // Something newer may have been installed or asked for while the policy was read.
            if ($generation !== $this->generation()) {
                continue;
            }

            // The refresh that completes a replica's copy asks for another read.
            if ($policy !== null) {
                $this->install($policy);
            }

            $this->readGeneration = $generation;
        }

        return $this->current;
    }

    private function install(AccessControlInterface $policy): void
    {
        if ($this->backend !== null && $policy instanceof BackendAwareInterface) {
            $policy->setBackend($this->backend);
        }

        $this->current = $policy;
        $this->isRefusing = false;
    }
}
