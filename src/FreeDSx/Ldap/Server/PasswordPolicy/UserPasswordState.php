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

use DateTimeImmutable;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\PasswordPolicyException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\PasswordPolicy\State\ChangeState;
use FreeDSx\Ldap\Server\PasswordPolicy\State\ExpirationState;
use FreeDSx\Ldap\Server\PasswordPolicy\State\LockoutState;
use FreeDSx\Ldap\Server\PasswordPolicy\State\PolicyInstants;
use FreeDSx\Ldap\Server\PasswordPolicy\State\StateAttributes;
use FreeDSx\Ldap\Server\PasswordPolicy\State\ValidityWindow;

/**
 * Immutable snapshot of a user entry's draft-behera password-policy operational attributes.
 */
final readonly class UserPasswordState
{
    /**
     * The operational attributes a state is read from.
     */
    public const ATTRIBUTES = [
        PasswordPolicyOid::NAME_PWD_CHANGED_TIME,
        PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
        PasswordPolicyOid::NAME_PWD_ACCOUNT_UNLOCKED_TIME,
        PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
        PasswordPolicyOid::NAME_PWD_HISTORY,
        PasswordPolicyOid::NAME_PWD_GRACE_USE_TIME,
        PasswordPolicyOid::NAME_PWD_RESET,
        PasswordPolicyOid::NAME_PWD_POLICY_SUBENTRY,
        PasswordPolicyOid::NAME_PWD_START_TIME,
        PasswordPolicyOid::NAME_PWD_END_TIME,
        PasswordPolicyOid::NAME_PWD_LAST_SUCCESS,
        AttributeTypeOid::NAME_CREATE_TIMESTAMP,
    ];

    /**
     * The operational attributes a bind records.
     */
    public const RECORDED_BY_BIND = [
        PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
        PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
        PasswordPolicyOid::NAME_PWD_GRACE_USE_TIME,
        PasswordPolicyOid::NAME_PWD_LAST_SUCCESS,
    ];

    /**
     * The attributes an account's own entry decides its use by, read apart from any password-derived state.
     */
    private const OWN_STATE_ATTRIBUTES = [
        PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
        PasswordPolicyOid::NAME_PWD_START_TIME,
        PasswordPolicyOid::NAME_PWD_END_TIME,
    ];

    public function __construct(
        public LockoutState $lockout = new LockoutState(),
        public ExpirationState $expiration = new ExpirationState(),
        public ChangeState $change = new ChangeState(),
        public ValidityWindow $validity = new ValidityWindow(),
        public ?Dn $policySubentry = null,
    ) {}

    /**
     * Unreadable state fails the operation rather than the session, and says nothing about the entry it came from.
     *
     * @throws OperationException when an operational attribute value other than a history value fails to parse.
     */
    public static function fromEntry(Entry $entry): self
    {
        $attributes = new StateAttributes($entry);

        try {
            return new self(
                lockout: LockoutState::fromAttributes($attributes),
                expiration: ExpirationState::fromAttributes($attributes),
                change: ChangeState::fromAttributes($attributes),
                validity: ValidityWindow::fromAttributes($attributes),
                policySubentry: $attributes->dn(PasswordPolicyOid::NAME_PWD_POLICY_SUBENTRY),
            );
        } catch (PasswordPolicyException $e) {
            throw new OperationException(
                'The password policy state could not be read.',
                ResultCode::OTHER,
                $e,
            );
        }
    }

    /**
     * The disable and the validity window alone, unaffected by any other state the entry holds.
     *
     * @throws OperationException when the lock or a validity time fails to parse.
     */
    public static function ownStateFromEntry(Entry $entry): self
    {
        $attributes = [];

        foreach (self::OWN_STATE_ATTRIBUTES as $name) {
            // Only the untagged attribute counts, as an attribute option names a separate attribute.
            $attribute = $entry->get(
                $name,
                true,
            );

            if ($attribute !== null) {
                $attributes[] = $attribute;
            }
        }

        return self::fromEntry(new Entry(
            $entry->getDn(),
            ...$attributes,
        ));
    }

    /**
     * The same state without its last successful bind.
     */
    public function withoutLastSuccess(): self
    {
        return $this->withExpiration($this->expiration->withLastSuccess(null));
    }

    /**
     * The same state with the later of its own last successful bind and the given one.
     */
    public function withLaterSuccess(?DateTimeImmutable $success): self
    {
        if ($success === null || PolicyInstants::isAtOrAfter($this->expiration->lastSuccess, $success)) {
            return $this;
        }

        return $this->withExpiration($this->expiration->withLastSuccess($success));
    }

    private function withExpiration(ExpirationState $expiration): self
    {
        return new self(
            lockout: $this->lockout,
            expiration: $expiration,
            change: $this->change,
            validity: $this->validity,
            policySubentry: $this->policySubentry,
        );
    }
}
