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

namespace Tests\Unit\FreeDSx\Ldap\Server\Initialization\Requirement;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorageService;
use FreeDSx\Ldap\Server\Initialization\Requirement\ManagerPasswordRequirement;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class ManagerPasswordRequirementTest extends TestCase
{
    use ServerContainerTrait;

    private const HASHED_PASSWORD = '{SSHA}x4YEGdfI4i0qROaY3NTHCmwSJY5zYWx0';

    private PasswordStorageService&MockObject $passwordStorage;

    private ManagerPasswordRequirement $subject;

    protected function setUp(): void
    {
        $this->passwordStorage = $this->createMock(PasswordStorageService::class);
        $this->passwordStorage
            ->method('recover')
            ->willReturn(null);
        $this->subject = new ManagerPasswordRequirement(
            self::HASHED_PASSWORD,
            $this->passwordStorage,
        );
    }

    public function test_a_manager_password_a_bind_could_verify_is_met(): void
    {
        $this->passwordStorage
            ->expects(self::once())
            ->method('assertVerifiable')
            ->with(self::HASHED_PASSWORD);

        $this->subject->assertMet();
    }

    public function test_a_manager_password_no_bind_could_verify_is_refused_with_why(): void
    {
        $this->passwordStorage
            ->method('assertVerifiable')
            ->willThrowException(new InvalidArgumentException('The "{SHA}" password scheme is not supported.'));

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage(
            'The manager password can never be verified. The "{SHA}" password scheme is not supported.',
        );

        $this->subject->assertMet();
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function cleartextPasswordProvider(): iterable
    {
        yield 'with no scheme' => ['a-cleartext-secret'];
        yield 'under the CLEAR scheme' => ['{CLEAR}a-cleartext-secret'];
        yield 'under the CLEARTEXT scheme' => ['{CLEARTEXT}a-cleartext-secret'];
    }

    #[DataProvider('cleartextPasswordProvider')]
    public function test_a_manager_password_given_in_cleartext_is_refused(string $password): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('The manager password must be given hashed, under a one-way {SCHEME} prefix.');

        (new ManagerPasswordRequirement(
            $password,
            $this->fromContainer(PasswordStorageService::class),
        ))->assertMet();
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function strongHashProvider(): iterable
    {
        yield 'argon2id' => ['{ARGON2}' . password_hash(
            'a-secret',
            PASSWORD_ARGON2ID,
        )];
        yield 'bcrypt' => ['{BCRYPT}' . password_hash(
            'a-secret',
            PASSWORD_BCRYPT,
            ['cost' => 4],
        )];
        yield 'salted SHA-1' => [self::HASHED_PASSWORD];
        yield 'SHA-512 crypt' => ['{CRYPT}' . crypt(
            'a-secret',
            '$6$rounds=5000$saltsaltsalt$',
        )];
        yield 'bcrypt crypt' => ['{CRYPT}' . password_hash(
            'a-secret',
            PASSWORD_BCRYPT,
            ['cost' => 4],
        )];
    }

    #[DataProvider('strongHashProvider')]
    public function test_a_well_formed_salted_manager_password_is_met(string $password): void
    {
        $this->expectNotToPerformAssertions();

        (new ManagerPasswordRequirement(
            $password,
            $this->fromContainer(PasswordStorageService::class),
        ))->assertMet();
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function weakHashProvider(): iterable
    {
        yield 'unsalted SHA-1' => ['{SHA}jLIjfQZ5yojbZGTqxg2pY0VROWQ='];
        yield 'unsalted MD5' => ['{MD5}gnzLDuqKcGxMNKFokfhOew=='];
        yield 'DES crypt, which reads only 8 characters' => ['{CRYPT}abJnggxhB/yWI'];
        yield 'an empty hash' => ['{SHA}'];
        yield 'salted SHA-1 too short to hold a salt' => ['{SSHA}YQ=='];
        yield 'salted SHA-1 that is not base64' => ['{SSHA}!!!!'];
        yield 'an empty crypt' => ['{CRYPT}'];
        yield 'a crypt no password matches' => ['{CRYPT}*0'];
        yield 'argon2 that is not an argon2 hash' => ['{ARGON2}not-a-hash'];
        yield 'a truncated bcrypt' => ['{BCRYPT}$2y$04$short'];
        yield 'an unsupported scheme' => ['{PBKDF2-SHA512}10000$c2FsdA$aGFzaA'];
    }

    #[DataProvider('weakHashProvider')]
    public function test_an_unsalted_truncating_or_malformed_manager_password_is_refused(string $password): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage(
            'The manager password must be a well-formed salted {ARGON2}, {BCRYPT}, {SSHA} or {CRYPT} hash.',
        );

        (new ManagerPasswordRequirement(
            $password,
            $this->fromContainer(PasswordStorageService::class),
        ))->assertMet();
    }

    public function test_a_server_with_no_manager_password_configured_is_met(): void
    {
        $this->passwordStorage
            ->expects(self::never())
            ->method('assertVerifiable');

        (new ManagerPasswordRequirement(
            null,
            $this->passwordStorage,
        ))->assertMet();
    }
}
