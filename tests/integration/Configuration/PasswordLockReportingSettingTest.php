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

use FreeDSx\Ldap\Control\PwdPolicyError;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Support\FreeDSx\Ldap\RawClientQueueTrait;

/**
 * Reports a refused bind's reason once the manager turns lock reporting on in cn=config.
 */
final class PasswordLockReportingSettingTest extends ServerTestCase
{
    use RawClientQueueTrait;

    private const NOT_YET_VALID_DN = 'cn=not-yet-valid-user,dc=foo,dc=bar';

    private const PASSWORD = '12345';

    public function setUp(): void
    {
        $this->setServerMode('ldap-password-policy');

        parent::setUp();

        $this->createServerProcess(
            'tcp',
            [
                '--manager',
                '--log',
            ],
        );
    }

    public function test_a_refused_bind_reports_its_reason_once_the_manager_turns_lock_reporting_on(): void
    {
        $unreported = $this->policyBind(
            self::NOT_YET_VALID_DN,
            self::PASSWORD,
        );

        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            ConfigDn::Password->value,
            Change::replace(
                'freeDSxPasswordReportAccountLock',
                'TRUE',
            ),
        )));
        $this->waitForServerOutput('Server configuration reloaded');

        self::assertSame(
            [
                [ResultCode::INVALID_CREDENTIALS, 'Invalid credentials.', null],
                [ResultCode::INVALID_CREDENTIALS, 'Invalid credentials.', PwdPolicyError::ACCOUNT_LOCKED],
            ],
            [
                $unreported,
                $this->policyBind(
                    self::NOT_YET_VALID_DN,
                    self::PASSWORD,
                ),
            ],
        );
    }
}
