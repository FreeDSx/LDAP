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

namespace Tests\Support\FreeDSx\Ldap\Server\AccessControl;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\AccessControl\Target\TargetMatcherInterface;
use Tests\Support\FreeDSx\Ldap\Server\System\OperatingSystem;

use function str_starts_with;

/**
 * Waits before matching each generated entry.
 */
final readonly class SlowGeneratedEntriesTarget implements TargetMatcherInterface
{
    public function __construct(private int $milliseconds) {}

    public function matches(Dn $dn): bool
    {
        if (!str_starts_with($dn->normalizedString(), 'cn=entry-')) {
            return false;
        }

        $this->wait();

        return true;
    }

    private function wait(): void
    {
        if (!OperatingSystem::isWindows()) {
            usleep($this->milliseconds * 1000);

            return;
        }
        $end = hrtime(true) + $this->milliseconds * 1_000_000;

        // A short sleep there can take several times as long.
        do {
            $now = hrtime(true);
        } while ($now < $end);
    }
}
