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

namespace Tests\Integration\FreeDSx\Ldap\Configuration;

use PHPUnit\Framework\Attributes\Group;

#[Group('runner-twin-swoole')]
final class SharedPolicyAssignmentSwooleTest extends SharedPolicyAssignmentTestCase
{
    public function setUp(): void
    {
        $this->requireSwoole();

        parent::setUp();
    }

    protected function serverArgs(): array
    {
        return [
            '--runner=swoole',
            '--storage=memory',
        ];
    }
}
