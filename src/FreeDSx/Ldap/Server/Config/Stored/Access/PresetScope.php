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

namespace FreeDSx\Ldap\Server\Config\Stored\Access;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\AccessControl\Preset\RulePresets;

use function array_map;
use function array_merge;
use function sprintf;

/**
 * The presets of a stored access rule and the entries they reach.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class PresetScope
{
    /**
     * @var list<AccessScope>
     */
    private array $grants;

    /**
     * @param list<AccessPreset> $presets
     * @param list<AccessTarget> $targets
     *
     * @throws InvalidArgumentException when a preset is given no entries or ones it cannot be limited to
     */
    public function __construct(
        public array $presets,
        public array $targets,
    ) {
        foreach ($presets as $preset) {
            $this->assertTargetsFit($preset);
        }

        $this->grants = array_merge(...array_map(
            $this->grantsOf(...),
            $presets,
        ));
    }

    /**
     * The rights the presets stand for and what each of them reaches.
     *
     * @return list<AccessScope>
     */
    public function grants(): array
    {
        return $this->grants;
    }

    /**
     * @throws InvalidArgumentException
     */
    private function assertTargetsFit(AccessPreset $preset): void
    {
        if ($this->targets === []) {
            throw new InvalidArgumentException(sprintf(
                'The preset "%s" needs the entries it covers.',
                $preset->value,
            ));
        }
        if ($preset !== AccessPreset::PasswordPolicyStateAccess) {
            return;
        }

        foreach ($this->targets as $target) {
            if (!$target->isEveryEntry()) {
                throw new InvalidArgumentException(sprintf(
                    'The preset "%s" can only cover every entry.',
                    $preset->value,
                ));
            }
        }
    }

    /**
     * @return non-empty-list<AccessScope>
     */
    private function grantsOf(AccessPreset $preset): array
    {
        return match ($preset) {
            AccessPreset::ManageEntries => $this->managing(),
            AccessPreset::PasswordReset => [$this->modifying(AttributeTypeOid::NAME_USER_PASSWORD)],
            AccessPreset::AccountStatus => [
                $this->modifying(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME),
                ...self::seeing([PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME]),
            ],
            AccessPreset::PasswordPolicyStateAccess => self::seeing(RulePresets::PASSWORD_POLICY_STATE_ATTRIBUTES),
        };
    }

    /**
     * @return non-empty-list<AccessScope>
     */
    private function managing(): array
    {
        return [
            new AccessScope(
                [
                    AccessRight::Search,
                    AccessRight::Compare,
                    AccessRight::Add,
                    AccessRight::Modify,
                    AccessRight::Delete,
                    AccessRight::Rename,
                ],
                $this->targets,
                [AccessScope::EVERY_ATTRIBUTE],
            ),
            new AccessScope(
                [
                    AccessRight::MoveIn,
                    AccessRight::MoveOut,
                ],
                $this->targets,
            ),
        ];
    }

    private function modifying(string $attribute): AccessScope
    {
        return new AccessScope(
            [AccessRight::Modify],
            $this->targets,
            [$attribute],
        );
    }

    /**
     * @param list<string> $attributes
     *
     * @return non-empty-list<AccessScope>
     */
    private static function seeing(array $attributes): array
    {
        return [
            // Keeps a later deny of reading from withholding them.
            new AccessScope(
                [AccessRight::Read],
                [AccessTarget::everyEntry()],
                $attributes,
            ),
            new AccessScope(
                [AccessRight::ReadConfidential],
                attributes: $attributes,
            ),
        ];
    }
}
