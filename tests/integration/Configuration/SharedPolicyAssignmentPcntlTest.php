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

use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use PHPUnit\Framework\Attributes\Group;
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\PcntlRunnerTrait;

#[Group('runner-twin-pcntl')]
final class SharedPolicyAssignmentPcntlTest extends SharedPolicyAssignmentTestCase
{
    use PcntlRunnerTrait;

    public function test_a_shared_policy_that_is_not_stored_cannot_be_assigned(): void
    {
        self::assertSame(
            ResultCode::CONSTRAINT_VIOLATION,
            $this->adminResult(self::assign('cn=missing,' . ConfigDn::PasswordPolicies->value)),
        );
    }

    protected function serverArgs(): array
    {
        return [
            '--runner=pcntl',
            '--storage=sqlite',
        ];
    }
}
