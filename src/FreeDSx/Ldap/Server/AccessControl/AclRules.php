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

namespace FreeDSx\Ldap\Server\AccessControl;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Server\GeneratedEntry;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeModifyRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ConfidentialAccessRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ControlRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ExtendedOperationRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\FilterAccessRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRuleInterface;
use FreeDSx\Ldap\Server\AccessControl\Rule\RelocationRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\ReplicaNodeSubjectMatcher;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;
use FreeDSx\Ldap\Server\AccessControl\Target\AnyTargetMatcher;
use FreeDSx\Ldap\Server\AccessControl\Target\DnTargetMatcher;
use FreeDSx\Ldap\Server\AccessControl\Target\TargetMatcherInterface;

use function array_values;

/**
 * The rule sets and defaults that configure {@see RuleBasedAccessControl}.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class AclRules
{
    /**
     * Personal attributes an identity may change on its own entry, so callers can extend rather than retype them.
     *
     * @var list<string>
     *
     * @see self::withSelfServiceWrites()
     */
    public const SELF_WRITABLE_ATTRIBUTES = [
        'description',
        'displayName',
        'givenName',
        'initials',
        'jpegPhoto',
        'labeledURI',
    ];

    /**
     * The confidential password policy state attributes the credential protection grants to the administrator.
     *
     * @var list<string>
     *
     * @see self::withCredentialProtection()
     * @see self::withPasswordPolicyStateAccess()
     */
    public const PASSWORD_POLICY_STATE_ATTRIBUTES = [
        PasswordPolicyOid::NAME_PWD_CHANGED_TIME,
        PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
        PasswordPolicyOid::NAME_PWD_ACCOUNT_UNLOCKED_TIME,
        PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
        PasswordPolicyOid::NAME_PWD_GRACE_USE_TIME,
        PasswordPolicyOid::NAME_PWD_START_TIME,
        PasswordPolicyOid::NAME_PWD_END_TIME,
        PasswordPolicyOid::NAME_PWD_LAST_SUCCESS,
        PasswordPolicyOid::NAME_PWD_RESET,
        PasswordPolicyOid::NAME_PWD_POLICY_SUBENTRY,
    ];

    /**
     * @param OperationRuleInterface[] $operations Evaluated in order; first match wins, per changed attribute for a Modify.
     * @param AttributeRule[] $attributes Evaluated per attribute in order; first match wins.
     * @param ControlRule[] $controls Evaluated per control in order; first match wins.
     * @param ExtendedOperationRule[] $extendedOps Evaluated per extended operation in order; first match wins.
     * @param ConfidentialAccessRule[] $confidential Evaluated per confidential attribute in order; first match wins.
     * @param RelocationRule[] $relocations Evaluated per container and direction in order; first match wins.
     * @param FilterAccessRule[] $filters Evaluated per filter attribute in order; first match wins.
     * @param list<SubjectMatcherInterface> $administrators The administrators the credential protection was given.
     */
    private function __construct(
        private array $operations = [],
        private array $attributes = [],
        private array $controls = [],
        private array $extendedOps = [],
        private array $confidential = [],
        private array $relocations = [],
        private array $filters = [],
        private array $administrators = [],
    ) {}

    /**
     * A blank ruleset to build up with the with* methods; anything left unmatched is denied.
     *
     * Unlike secureDefault() it adds no credential protection, so any userPassword rule is yours to add.
     *
     * @param OperationRuleInterface[] $operations
     * @param AttributeRule[] $attributes
     * @param ControlRule[] $controls
     * @param ExtendedOperationRule[] $extendedOps
     * @param ConfidentialAccessRule[] $confidential
     * @param RelocationRule[] $relocations
     * @param FilterAccessRule[] $filters
     */
    public static function fromEmpty(
        array $operations = [],
        array $attributes = [],
        array $controls = [],
        array $extendedOps = [],
        array $confidential = [],
        array $relocations = [],
        array $filters = [],
    ): self {
        return new self(
            $operations,
            $attributes,
            $controls,
            $extendedOps,
            $confidential,
            $relocations,
            $filters,
        );
    }

    /**
     * @return OperationRuleInterface[]
     */
    public function getOperationRules(): array
    {
        return $this->operations;
    }

    /**
     * @return AttributeRule[]
     */
    public function getAttributeRules(): array
    {
        return $this->attributes;
    }

    /**
     * @return ControlRule[]
     */
    public function getControlRules(): array
    {
        return $this->controls;
    }

    /**
     * @return ExtendedOperationRule[]
     */
    public function getExtendedOperationRules(): array
    {
        return $this->extendedOps;
    }

    /**
     * @return ConfidentialAccessRule[]
     */
    public function getConfidentialAccessRules(): array
    {
        return $this->confidential;
    }

    /**
     * @return RelocationRule[]
     */
    public function getRelocationRules(): array
    {
        return $this->relocations;
    }

    /**
     * @return FilterAccessRule[]
     */
    public function getFilterAccessRules(): array
    {
        return $this->filters;
    }

    /**
     * The administrators the credential protection was given.
     *
     * @return list<SubjectMatcherInterface>
     */
    public function getAdministrators(): array
    {
        return $this->administrators;
    }

    /**
     * Discards every operation rule already present, including any the secure default installed.
     */
    public function replaceOperationRules(OperationRuleInterface ...$operations): self
    {
        return new self(
            $operations,
            $this->attributes,
            $this->controls,
            $this->extendedOps,
            $this->confidential,
            $this->relocations,
            $this->filters,
            $this->administrators,
        );
    }

    /**
     * Discards every attribute rule already present, including the credential protection of the secure default.
     */
    public function replaceAttributeRules(AttributeRule ...$attributes): self
    {
        return new self(
            $this->operations,
            $attributes,
            $this->controls,
            $this->extendedOps,
            $this->confidential,
            $this->relocations,
            $this->filters,
            $this->administrators,
        );
    }

    /**
     * Discards every control rule already present, including any the secure default installed.
     */
    public function replaceControlRules(ControlRule ...$controls): self
    {
        return new self(
            $this->operations,
            $this->attributes,
            $controls,
            $this->extendedOps,
            $this->confidential,
            $this->relocations,
            $this->filters,
            $this->administrators,
        );
    }

    /**
     * Discards every extended operation rule already present, including any the secure default installed.
     */
    public function replaceExtendedOperationRules(ExtendedOperationRule ...$extendedOps): self
    {
        return new self(
            $this->operations,
            $this->attributes,
            $this->controls,
            $extendedOps,
            $this->confidential,
            $this->relocations,
            $this->filters,
            $this->administrators,
        );
    }

    /**
     * Rules gating reads of schema attributes marked X-CONFIDENTIAL; nothing may read them without a grant.
     *
     * Discards every confidential rule already present.
     */
    public function replaceConfidentialAccess(ConfidentialAccessRule ...$confidential): self
    {
        return new self(
            $this->operations,
            $this->attributes,
            $this->controls,
            $this->extendedOps,
            $confidential,
            $this->relocations,
            $this->filters,
            $this->administrators,
        );
    }

    /**
     * Rules gating whether entries may leave or arrive in a container, consulted only when a move changes the parent.
     *
     * Discards every relocation rule already present.
     */
    public function replaceRelocationRules(RelocationRule ...$relocations): self
    {
        return new self(
            $this->operations,
            $this->attributes,
            $this->controls,
            $this->extendedOps,
            $this->confidential,
            $relocations,
            $this->filters,
            $this->administrators,
        );
    }

    /**
     * Rules gating which attributes may be named in a search filter; anything unmatched stays filterable.
     *
     * Discards every filter rule already present.
     */
    public function replaceFilterAccess(FilterAccessRule ...$filters): self
    {
        return new self(
            $this->operations,
            $this->attributes,
            $this->controls,
            $this->extendedOps,
            $this->confidential,
            $this->relocations,
            $filters,
            $this->administrators,
        );
    }

    /**
     * Discards the administrators recorded so far, for respelling them alongside the rules.
     *
     * @internal
     */
    public function replaceAdministrators(SubjectMatcherInterface ...$administrators): self
    {
        return new self(
            $this->operations,
            $this->attributes,
            $this->controls,
            $this->extendedOps,
            $this->confidential,
            $this->relocations,
            $this->filters,
            array_values($administrators),
        );
    }

    /**
     * Append operation rules, so anything already present matches first.
     */
    public function appendOperationRules(OperationRuleInterface ...$operations): self
    {
        return $this->replaceOperationRules(
            ...$this->operations,
            ...$operations,
        );
    }

    /**
     * Append attribute rules, so anything already present matches first.
     */
    public function appendAttributeRules(AttributeRule ...$attributes): self
    {
        return $this->replaceAttributeRules(
            ...$this->attributes,
            ...$attributes,
        );
    }

    /**
     * Append control rules, so anything already present matches first.
     */
    public function appendControlRules(ControlRule ...$controls): self
    {
        return $this->replaceControlRules(
            ...$this->controls,
            ...$controls,
        );
    }

    /**
     * Append extended operation rules, so anything already present matches first.
     */
    public function appendExtendedOperationRules(ExtendedOperationRule ...$extendedOps): self
    {
        return $this->replaceExtendedOperationRules(
            ...$this->extendedOps,
            ...$extendedOps,
        );
    }

    /**
     * Append confidential access rules, so anything already present matches first.
     */
    public function appendConfidentialAccess(ConfidentialAccessRule ...$confidential): self
    {
        return $this->replaceConfidentialAccess(
            ...$this->confidential,
            ...$confidential,
        );
    }

    /**
     * Append filter access rules, so anything already present matches first.
     */
    public function appendFilterAccess(FilterAccessRule ...$filters): self
    {
        return $this->replaceFilterAccess(
            ...$this->filters,
            ...$filters,
        );
    }

    /**
     * Append relocation rules, so anything already present matches first.
     */
    public function appendRelocationRules(RelocationRule ...$relocations): self
    {
        return $this->replaceRelocationRules(
            ...$this->relocations,
            ...$relocations,
        );
    }

    /**
     * Prepend operation rules, so these match ahead of anything already present.
     */
    public function prependOperationRules(OperationRuleInterface ...$operations): self
    {
        return $this->replaceOperationRules(
            ...$operations,
            ...$this->operations,
        );
    }

    /**
     * Prepend attribute rules, so these match ahead of anything already present.
     */
    public function prependAttributeRules(AttributeRule ...$attributes): self
    {
        return $this->replaceAttributeRules(
            ...$attributes,
            ...$this->attributes,
        );
    }

    /**
     * Prepend control rules, so these match ahead of anything already present.
     */
    public function prependControlRules(ControlRule ...$controls): self
    {
        return $this->replaceControlRules(
            ...$controls,
            ...$this->controls,
        );
    }

    /**
     * Prepend extended operation rules, so these match ahead of anything already present.
     */
    public function prependExtendedOperationRules(ExtendedOperationRule ...$extendedOps): self
    {
        return $this->replaceExtendedOperationRules(
            ...$extendedOps,
            ...$this->extendedOps,
        );
    }

    /**
     * Prepend confidential access rules, so these match ahead of anything already present.
     */
    public function prependConfidentialAccess(ConfidentialAccessRule ...$confidential): self
    {
        return $this->replaceConfidentialAccess(
            ...$confidential,
            ...$this->confidential,
        );
    }

    /**
     * Prepend filter access rules. These match ahead of anything already present.
     */
    public function prependFilterAccess(FilterAccessRule ...$filters): self
    {
        return $this->replaceFilterAccess(
            ...$filters,
            ...$this->filters,
        );
    }

    /**
     * Grant replicas, by default every registered read-only node, the content-sync control and the password-policy
     * forward over $target.
     *
     * $target bounds both what may be synced and which entries policy state may be forwarded for. No attribute read
     * grant is needed, since a sync ships visible entries whole. Only a registered node may forward.
     */
    public function withReplicaGrants(
        SubjectMatcherInterface $replica = new ReplicaNodeSubjectMatcher(),
        TargetMatcherInterface $target = new AnyTargetMatcher(),
    ): self {
        return $this
            ->appendControlRules(ControlRule::allow(
                $replica,
                $target,
                Control::OID_SYNC_REQUEST,
            ))
            ->appendExtendedOperationRules(ExtendedOperationRule::allow(
                $replica,
                ExtendedRequest::OID_PPOLICY_STATE_FORWARD,
            ))
            // Bounds the entries the targetless forward may reach, ahead of the credential protection's deny on the lock.
            ->prependAttributeRules(AttributeRule::allow(
                $replica,
                $target,
                PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                PasswordPolicyOid::NAME_PWD_LAST_SUCCESS,
                PasswordPolicyOid::NAME_PWD_GRACE_USE_TIME,
            )->forWrite());
    }

    /**
     * The secure default, where reads are open to authenticated identities and writes require a grant.
     *
     * @see self::withSelfServiceWrites()
     * @see self::withMonitorAccess()
     * @see self::withCredentialProtection()
     * @see self::withReplicaGrants()
     */
    public static function secureDefault(?SubjectMatcherInterface $administrators = null): self
    {
        $anyTarget = new AnyTargetMatcher();

        $rules = self::fromEmpty(
            operations: [
                OperationRule::allow(
                    Subject::authenticated(),
                    $anyTarget,
                    OperationType::Search,
                    OperationType::Compare,
                ),
            ],
        );

        if ($administrators !== null) {
            $rules = $rules->withFullAccess($administrators);
        }

        // After the credential protection, whose deny on the lock would otherwise come first.
        return $rules
            ->withMonitorAccess($administrators)
            ->withCredentialProtection($administrators)
            ->withReplicaGrants();
    }

    /**
     * Append a grant of every operation and every attribute write for a subject over $target.
     *
     * Controls, extended operations, and confidential attributes are gated separately and are not included.
     *
     * @see self::withCredentialProtection()
     * @see self::replaceConfidentialAccess()
     */
    public function withFullAccess(
        SubjectMatcherInterface $subject,
        TargetMatcherInterface $target = new AnyTargetMatcher(),
    ): self {
        return $this
            ->appendOperationRules(OperationRule::allow(
                $subject,
                $target,
            ))
            ->appendAttributeRules(AttributeRule::allow(
                $subject,
                $target,
            )->forWrite())
            ->appendRelocationRules(RelocationRule::allow(
                $subject,
                $target,
            ));
    }

    /**
     * Append a grant letting $subject read the password policy state attributes, alongside any grant already made.
     *
     * @see self::PASSWORD_POLICY_STATE_ATTRIBUTES
     */
    public function withPasswordPolicyStateAccess(SubjectMatcherInterface $subject): self
    {
        return $this->appendConfidentialAccess(ConfidentialAccessRule::allow(
            $subject,
            ...self::PASSWORD_POLICY_STATE_ATTRIBUTES,
        ));
    }

    /**
     * Let $subject lock and unlock the accounts in $target by a Modify of the lock alone, and read the lock on any entry.
     */
    public function withAccountUnlock(
        SubjectMatcherInterface $subject,
        TargetMatcherInterface $target = new AnyTargetMatcher(),
    ): self {
        return $this
            ->appendOperationRules(AttributeModifyRule::allow(
                $subject,
                $target,
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
            ))
            // Ahead of the credential protection's deny on the lock.
            ->prependAttributeRules(AttributeRule::allow(
                $subject,
                $target,
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
            )->forWrite())
            ->appendConfidentialAccess(ConfidentialAccessRule::allow(
                $subject,
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
            ));
    }

    /**
     * Withhold the attributes from $subject on every entry, in reads, filters and sort keys alike.
     *
     * @throws InvalidArgumentException when the subject needs an entry to match, as Subject::self() does
     */
    public function withholdAttributes(
        SubjectMatcherInterface $subject,
        string $attribute,
        string ...$attributes,
    ): self {
        return $this
            ->prependAttributeRules(AttributeRule::deny(
                $subject,
                new AnyTargetMatcher(),
                $attribute,
                ...$attributes,
            )->forRead())
            ->prependFilterAccess(FilterAccessRule::deny(
                $subject,
                $attribute,
                ...$attributes,
            ));
    }

    /**
     * Restrict searches of the subschema subentry to $subject, replacing any earlier rule for that entry.
     */
    public function withSubschemaAccess(?SubjectMatcherInterface $subject): self
    {
        return $this->withGeneratedEntryAccess(
            GeneratedEntry::Subschema->dn(),
            $subject,
        );
    }

    /**
     * Restrict searches of cn=monitor to $subject, or to nobody when it is null.
     */
    public function withMonitorAccess(?SubjectMatcherInterface $subject): self
    {
        return $this->withGeneratedEntryAccess(
            GeneratedEntry::Monitor->dn(),
            $subject,
        );
    }

    /**
     * Append the self-service rules to this rule set, letting an identity modify the given attributes of its own entry.
     *
     * The default set leaves out anything carrying authorization, identity, or account recovery, since self-service
     * on those is a route to escalation or account takeover. Widen it only with that in mind.
     *
     * @param list<string> $attributes Attributes writable on one's own entry; an empty list grants nothing.
     */
    public function withSelfServiceWrites(array $attributes = self::SELF_WRITABLE_ATTRIBUTES): self
    {
        // An AttributeRule with no attributes named matches every attribute, so an empty list must add no rule at all.
        if ($attributes === []) {
            return $this;
        }

        $anyTarget = new AnyTargetMatcher();

        return $this
            ->appendOperationRules(AttributeModifyRule::allow(
                Subject::self(),
                $anyTarget,
                ...$attributes,
            ))
            ->appendAttributeRules(AttributeRule::allow(
                Subject::self(),
                $anyTarget,
                ...$attributes,
            )->forWrite());
    }

    /**
     * Prepend the credential-protection rules to this rule set so they take precedence (first match wins):
     *
     * - userPassword is writable by self and the administrator, and readable by no one.
     * - Modify of one's own userPassword is permitted, appended so an earlier Modify deny still holds.
     * - pwdAccountLockedTime, which locks and unlocks an account, is writable by the administrator only.
     * - pwdHistory, which holds prior passwords, is readable by no one.
     * - The password policy state attributes are readable by the administrator only.
     * - PasswordModify is permitted for self and the administrator, denied to everyone else.
     * - Privileged controls are allowed to the administrator (otherwise the default deny applies).
     * - Privileged extended operations are allowed to the administrator (otherwise the default deny applies).
     * - The administrator is recorded, as a read-only node never admits one.
     */
    public function withCredentialProtection(?SubjectMatcherInterface $administrators = null): self
    {
        $anyTarget = new AnyTargetMatcher();

        $passwordModify = [
            OperationRule::allow(
                Subject::self(),
                $anyTarget,
                OperationType::PasswordModify,
            ),
        ];
        $credentials = [
            AttributeRule::allow(
                Subject::self(),
                $anyTarget,
                'userPassword',
            )->forWrite(),
        ];
        $controls = [];
        $extendedOps = [];
        $confidential = [];
        $recorded = $this->administrators;

        if ($administrators !== null) {
            $recorded[] = $administrators;
            $passwordModify[] = OperationRule::allow(
                $administrators,
                $anyTarget,
                OperationType::PasswordModify,
            );
            $credentials[] = AttributeRule::allow(
                $administrators,
                $anyTarget,
                'userPassword',
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
            )->forWrite();
            $controls[] = ControlRule::allow($administrators);
            $extendedOps[] = ExtendedOperationRule::allow($administrators);
            $confidential[] = ConfidentialAccessRule::allow(
                $administrators,
                ...self::PASSWORD_POLICY_STATE_ATTRIBUTES,
            );
        }

        $passwordModify[] = OperationRule::deny(
            Subject::anyone(),
            $anyTarget,
            OperationType::PasswordModify,
        );
        $credentials[] = AttributeRule::deny(
            Subject::anyone(),
            $anyTarget,
            'userPassword',
            PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
        )->forWrite();
        $credentials[] = AttributeRule::deny(
            Subject::anyone(),
            $anyTarget,
            'userPassword',
            PasswordPolicyOid::NAME_PWD_HISTORY,
        )->forRead();

        return $this
            ->prependOperationRules(...$passwordModify)
            ->appendOperationRules(AttributeModifyRule::allow(
                Subject::self(),
                $anyTarget,
                'userPassword',
            ))
            ->prependAttributeRules(...$credentials)
            ->prependControlRules(...$controls)
            ->prependExtendedOperationRules(...$extendedOps)
            ->prependConfidentialAccess(...$confidential)
            ->replaceAdministrators(...$recorded);
    }

    /**
     * Prepend an allow plus a catch-all deny for one entry, so first-match-wins makes this authoritative.
     */
    private function withGeneratedEntryAccess(
        Dn $dn,
        ?SubjectMatcherInterface $subject,
    ): self {
        $target = new DnTargetMatcher($dn->toString());

        $grant = $subject === null
            ? []
            : [
                OperationRule::allow(
                    $subject,
                    $target,
                    OperationType::Search,
                ),
            ];

        return $this->prependOperationRules(
            ...$grant,
            ...[OperationRule::deny(
                Subject::anyone(),
                $target,
                OperationType::Search,
            )],
        );
    }
}
