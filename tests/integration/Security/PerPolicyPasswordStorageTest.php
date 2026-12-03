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

namespace Tests\Integration\FreeDSx\Ldap\Security;

use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\LdapResult;
use FreeDSx\Ldap\Operation\Request\PasswordModifyRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Support\FreeDSx\Ldap\LdapBackendStorageCommand;

final class PerPolicyPasswordStorageTest extends ServerTestCase
{
    private const SEED_LDIF = __DIR__ . '/../../resources/seed/per-policy-storage-seed.ldif';

    private const BCRYPT_USER_DN = 'cn=bcrypt-user,ou=bcrypt-zone,dc=foo,dc=bar';

    private const CLEAR_USER_DN = 'cn=clear-user,ou=clear-zone,dc=foo,dc=bar';

    private const BROKEN_USER_DN = 'cn=broken-user,ou=broken-zone,dc=foo,dc=bar';

    public function setUp(): void
    {
        $this->setServerMode('ldap-backend-storage');

        parent::setUp();

        $this->createServerProcess(
            'tcp',
            [
                '--storage=sqlite',
                '--manager',
                '--seed-ldif=' . self::SEED_LDIF,
            ],
        );
    }

    public function test_a_password_written_under_a_bcrypt_policy_is_hashed_with_bcrypt(): void
    {
        $this->authenticateAdmin();

        $this->replacePassword(
            self::BCRYPT_USER_DN,
            'fresh-pass',
        );

        self::assertStringStartsWith(
            '{BCRYPT}',
            $this->storedPasswordFor(self::BCRYPT_USER_DN),
        );
        $this->assertBindsAs(
            self::BCRYPT_USER_DN,
            'fresh-pass',
        );
    }

    public function test_a_password_modify_exop_under_a_bcrypt_policy_is_hashed_with_bcrypt(): void
    {
        $this->authenticateAdmin();

        $this->ldapClient()->send(new PasswordModifyRequest(
            self::BCRYPT_USER_DN,
            null,
            'exop-pass',
        ));

        self::assertStringStartsWith(
            '{BCRYPT}',
            $this->storedPasswordFor(self::BCRYPT_USER_DN),
        );
        $this->assertBindsAs(
            self::BCRYPT_USER_DN,
            'exop-pass',
        );
    }

    public function test_a_password_written_under_a_clear_policy_is_stored_in_cleartext(): void
    {
        $this->authenticateAdmin();

        $this->replacePassword(
            self::CLEAR_USER_DN,
            'fresh-pass',
        );

        self::assertSame(
            '{CLEAR}fresh-pass',
            $this->storedPasswordFor(self::CLEAR_USER_DN),
        );
        $this->assertBindsAs(
            self::CLEAR_USER_DN,
            'fresh-pass',
        );
    }

    public function test_a_write_is_refused_when_the_governing_policy_names_an_unknown_scheme(): void
    {
        $this->authenticateAdmin();

        $this->expectException(OperationException::class);

        $this->replacePassword(
            self::BROKEN_USER_DN,
            'fresh-pass',
        );
    }

    private function replacePassword(
        string $dn,
        string $password,
    ): void {
        $this->ldapClient()->send(Operations::modify(
            $dn,
            Change::replace(
                'userPassword',
                $password,
            ),
        ));
    }

    private function storedPasswordFor(string $dn): string
    {
        $manager = $this->buildClient('tcp');
        $manager->bind(
            LdapBackendStorageCommand::MANAGER_DN,
            LdapBackendStorageCommand::MANAGER_PASSWORD,
        );
        $entry = $manager->read(
            $dn,
            ['userPassword'],
        );
        $manager->unbind();

        self::assertNotNull($entry);

        return (string) $entry->get('userPassword')?->firstValue();
    }

    private function assertBindsAs(
        string $dn,
        string $password,
    ): void {
        $client = $this->buildClient('tcp');
        $result = $client->bind(
            $dn,
            $password,
        )->getResponse();
        $client->unbind();

        self::assertInstanceOf(
            LdapResult::class,
            $result,
        );
        self::assertSame(
            ResultCode::SUCCESS,
            $result->getResultCode(),
        );
    }
}
