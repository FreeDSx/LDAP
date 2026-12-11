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

namespace Tests\Performance\FreeDSx\Ldap\Config;

use Tests\Performance\FreeDSx\Ldap\Workload\Mix\DefaultMix;
use Tests\Performance\FreeDSx\Ldap\Workload\Mix\ProductionMix;
use Tests\Support\FreeDSx\Ldap\Server\Command\JournalMode;
use Tests\Support\FreeDSx\Ldap\Server\Command\PasswordPolicyMode;
use Tests\Support\FreeDSx\Ldap\Server\Command\TlsMode;

/**
 * The defaults a run's features start from, each still overridable by its own option.
 */
enum FeatureLevel: string
{
    case Baseline = 'baseline';

    /**
     * What a production deployment turns on: LDAPS, an audit trail, a lockout policy and failed binds in the mix.
     */
    case Production = 'production';

    public function tls(): TlsMode
    {
        return match ($this) {
            self::Baseline => TlsMode::None,
            self::Production => TlsMode::Ldaps,
        };
    }

    public function journal(): JournalMode
    {
        return match ($this) {
            self::Baseline => JournalMode::Off,
            self::Production => JournalMode::Audit,
        };
    }

    public function passwordPolicy(): PasswordPolicyMode
    {
        return match ($this) {
            self::Baseline => PasswordPolicyMode::None,
            self::Production => PasswordPolicyMode::Lockout,
        };
    }

    public function mix(): string
    {
        return match ($this) {
            self::Baseline => DefaultMix::spec(),
            self::Production => ProductionMix::spec(),
        };
    }
}
