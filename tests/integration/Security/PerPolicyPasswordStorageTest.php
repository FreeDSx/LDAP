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
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\LdapResult;
use FreeDSx\Ldap\Operation\Request\PasswordModifyRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;

final class PerPolicyPasswordStorageTest extends ServerTestCase
{
    private const SEED_LDIF = __DIR__ . '/../../resources/seed/per-policy-storage-seed.ldif';

    private const BCRYPT_USER_DN = 'cn=bcrypt-user,ou=bcrypt-zone,dc=foo,dc=bar';

    private const CLEAR_USER_DN = 'cn=clear-user,ou=clear-zone,dc=foo,dc=bar';

    private const BROKEN_USER_DN = 'cn=broken-user,ou=broken-zone,dc=foo,dc=bar';

    private const SCRAM_USER_DN = 'cn=scram-user,ou=scram-zone,dc=foo,dc=bar';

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

    public function test_a_password_written_under_a_scram_policy_is_stored_as_a_scram_verifier(): void
    {
        $this->authenticateAdmin();

        $this->replacePassword(
            self::SCRAM_USER_DN,
            'fresh-pass',
        );

        self::assertStringStartsWith(
            '{SCRAM-SHA-256}SCRAM-SHA-256$15000:',
            $this->storedPasswordFor(self::SCRAM_USER_DN),
        );
        $this->assertBindsAs(
            self::SCRAM_USER_DN,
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

    public function test_a_self_add_of_the_stored_form_of_the_password_answers_as_a_wrong_one_does(): void
    {
        $client = $this->clearUserWithPassword('fresh-pass');

        $right = $this->answerTo(
            $client,
            Change::add(
                'userPassword',
                '{CLEAR}fresh-pass',
            ),
        );

        self::assertSame(
            $this->answerTo(
                $client,
                Change::add(
                    'userPassword',
                    '{CLEAR}wrong-pass',
                ),
            ),
            $right,
        );
        self::assertSame(
            ResultCode::CONSTRAINT_VIOLATION,
            $right[0],
        );
    }

    /**
     * @return array<string, array{int}>
     */
    public static function storedFormChangeTypeProvider(): array
    {
        return [
            'replace' => [Change::TYPE_REPLACE],
            'leading delete' => [Change::TYPE_DELETE],
        ];
    }

    #[DataProvider('storedFormChangeTypeProvider')]
    public function test_a_self_change_naming_the_stored_form_of_the_password_answers_as_a_wrong_one_does(int $type): void
    {
        $client = $this->clearUserWithPassword('fresh-pass');

        $right = $this->answerTo(
            $client,
            new Change(
                $type,
                'userPassword',
                '{CLEAR}fresh-pass',
            ),
        );

        self::assertSame(
            $this->answerTo(
                $client,
                new Change(
                    $type,
                    'userPassword',
                    '{CLEAR}wrong-pass',
                ),
            ),
            $right,
        );
        self::assertSame(
            ResultCode::CONSTRAINT_VIOLATION,
            $right[0],
        );
    }

    public function test_a_self_delete_of_the_stored_form_of_the_password_after_a_new_one_answers_as_a_wrong_one_does(): void
    {
        $client = $this->clearUserWithPassword('fresh-pass');

        $right = $this->answerTo(
            $client,
            Change::add(
                'userPassword',
                'next-pass',
            ),
            Change::delete(
                'userPassword',
                '{CLEAR}fresh-pass',
            ),
        );

        self::assertSame(
            $this->answerTo(
                $client,
                Change::add(
                    'userPassword',
                    'next-pass',
                ),
                Change::delete(
                    'userPassword',
                    '{CLEAR}wrong-pass',
                ),
            ),
            $right,
        );
        self::assertSame(
            ResultCode::CONSTRAINT_VIOLATION,
            $right[0],
        );
    }

    public function test_a_rename_naming_the_stored_form_of_the_password_answers_as_a_wrong_one_does(): void
    {
        $this->clearUserWithPassword('fresh-pass');

        $right = $this->renameAnswer('userPassword={CLEAR}fresh-pass');

        self::assertSame(
            $this->renameAnswer('userPassword={CLEAR}wrong-pass'),
            $right,
        );
        self::assertSame(
            ResultCode::NAMING_VIOLATION,
            $right[0],
        );
    }

    /**
     * @return array{int, string}
     */
    private function renameAnswer(string $newRdn): array
    {
        try {
            $this->ldapClient()->rename(
                self::CLEAR_USER_DN,
                $newRdn,
                false,
            );
        } catch (OperationException $e) {
            return [
                $e->getCode(),
                $e->getMessage(),
            ];
        }

        return [
            ResultCode::SUCCESS,
            '',
        ];
    }

    private function clearUserWithPassword(string $password): LdapClient
    {
        $this->authenticateAdmin();
        $this->replacePassword(
            self::CLEAR_USER_DN,
            $password,
        );
        $client = $this->buildClient('tcp');
        $client->bind(
            self::CLEAR_USER_DN,
            $password,
        );

        return $client;
    }

    /**
     * @return array{int, string}
     */
    private function answerTo(
        LdapClient $client,
        Change ...$changes,
    ): array {
        try {
            $client->send(Operations::modify(
                self::CLEAR_USER_DN,
                ...$changes,
            ));
        } catch (OperationException $e) {
            return [
                $e->getCode(),
                $e->getMessage(),
            ];
        }

        return [
            ResultCode::SUCCESS,
            '',
        ];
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
        $entry = $this->asManager(static fn(LdapClient $manager): ?Entry => $manager->read(
            $dn,
            ['userPassword'],
        ));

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
