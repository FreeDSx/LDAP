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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Policy;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\UnreadablePasswordPolicyException;
use FreeDSx\Ldap\Schema\Definition\ObjectClassOid;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigContextBuilder;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\SettingValues;
use FreeDSx\Ldap\Server\PasswordPolicy\GoverningPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;

use function array_filter;
use function array_map;
use function is_bool;

/**
 * A password policy as the entry the server stores it in.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class PolicyEntry
{
    /**
     * Whether an entry at the DN is a password policy shared by every server.
     */
    public static function isShared(Dn $dn): bool
    {
        return $dn->isChildOf(ConfigDn::PasswordPolicies->dn());
    }

    public static function build(
        ConfigDn $at,
        PasswordPolicy $policy,
    ): Entry {
        return Entry::fromArray(
            $at->value,
            [
                'objectClass' => [
                    ObjectClassOid::NAME_TOP,
                    ConfigContextBuilder::OBJECT_CLASS,
                    PasswordPolicyOid::NAME_PWD_POLICY,
                ],
                'cn' => [$at->dn()->getRdn()->getValue()],
                PasswordPolicyOid::NAME_PWD_ATTRIBUTE => [$policy->pwdAttribute],
                ...self::settingsOf($policy),
            ],
        );
    }

    /**
     * @throws InvalidArgumentException when the entry is not a policy a bind can be held to
     */
    public static function read(Entry $entry): PasswordPolicy
    {
        try {
            return GoverningPolicy::fromEntry($entry)->policy;
        } catch (UnreadablePasswordPolicyException $e) {
            throw new InvalidArgumentException(
                $e->getPrevious()?->getMessage() ?? $e->getMessage(),
                previous: $e,
            );
        }
    }

    /**
     * The values the policy specifies, leaving out each it does not.
     *
     * @return array<string, list<string>>
     */
    private static function settingsOf(PasswordPolicy $policy): array
    {
        $specified = array_filter(
            [
                PasswordPolicyOid::NAME_PWD_MIN_LENGTH => $policy->quality->minLength,
                PasswordPolicyOid::NAME_PWD_MAX_LENGTH => $policy->quality->maxLength,
                PasswordPolicyOid::NAME_PWD_IN_HISTORY => $policy->quality->inHistory,
                PasswordPolicyOid::NAME_PWD_CHECK_QUALITY => $policy->quality->checkQuality,
                PasswordPolicyOid::NAME_PWD_MIN_AGE => $policy->change->minAge,
                PasswordPolicyOid::NAME_PWD_MUST_CHANGE => $policy->change->mustChange,
                PasswordPolicyOid::NAME_PWD_ALLOW_USER_CHANGE => $policy->change->allowUserChange,
                PasswordPolicyOid::NAME_PWD_SAFE_MODIFY => $policy->change->safeModify,
                PasswordPolicyOid::NAME_PWD_MAX_AGE => $policy->expiration->maxAge,
                PasswordPolicyOid::NAME_PWD_EXPIRE_WARNING => $policy->expiration->expireWarning,
                PasswordPolicyOid::NAME_PWD_GRACE_AUTHN_LIMIT => $policy->expiration->graceAuthnLimit,
                PasswordPolicyOid::NAME_PWD_GRACE_EXPIRY => $policy->expiration->graceExpiry,
                PasswordPolicyOid::NAME_PWD_MAX_IDLE => $policy->expiration->maxIdle,
                PasswordPolicyOid::NAME_PWD_LOCKOUT => $policy->lockout->enabled,
                PasswordPolicyOid::NAME_PWD_LOCKOUT_DURATION => $policy->lockout->duration,
                PasswordPolicyOid::NAME_PWD_MAX_FAILURE => $policy->lockout->maxFailure,
                PasswordPolicyOid::NAME_PWD_FAILURE_COUNT_INTERVAL => $policy->lockout->failureCountInterval,
                PasswordPolicyOid::NAME_PWD_MAX_RECORDED_FAILURE => $policy->lockout->maxRecordedFailure,
                PasswordPolicyOid::NAME_PWD_MIN_DELAY => $policy->lockout->minDelay,
                PasswordPolicyOid::NAME_PWD_MAX_DELAY => $policy->lockout->maxDelay,
                PasswordPolicyOid::NAME_PWD_STORAGE_SCHEME => $policy->storageScheme?->policyName(),
            ],
            static fn(int|bool|string|null $value): bool => $value !== null,
        );

        return array_map(
            static fn(int|bool|string $value): array => [
                is_bool($value)
                    ? SettingValues::fromBoolean($value)
                    : (string) $value,
            ],
            $specified,
        );
    }
}
