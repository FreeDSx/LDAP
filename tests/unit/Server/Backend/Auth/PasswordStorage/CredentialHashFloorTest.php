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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage;

use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\CredentialHashFloor;
use FreeDSx\Ldap\Server\Config\PasswordHashLimits;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class CredentialHashFloorTest extends TestCase
{
    private const ARGON2ID_AT_THE_FLOOR = '{ARGON2}$argon2id$v=19$m=7168,t=5,p=1$d3lBQTQ2TS9KV3lvNzRPUg'
        . '$DFq7FW/Cl1hkmIUILHM1Rens4u6n+iE2fxWzRQbwrKI';

    private const ARGON2ID_CHEAP = '{ARGON2}$argon2id$v=19$m=8,t=1,p=1$YzZXLnBXWTJPVmJTNmdWNg'
        . '$f7oof1bhu6XESLYMuLqpmS7ajWIAjwtn73UY9fE8RbI';

    private const SHA512_CRYPT_1000_ROUNDS = '{CRYPT}$6$rounds=1000$saltsaltsalt$ZNd8TG8ZPfr9b1qgG03NDEqhCAaPLD4/chwx6'
        . 'ODxZDbu9qnT0ybILqto/AMKnZQ8imYdbu/9ttXvE2V57cnSO/';

    private const SHA256_CRYPT = '{CRYPT}$5$saltsaltsalt$0fgxaC8HaowC6TR4FZE88lVWtv8.0rsmj71G5BImol3';

    private const SCRAM_VERIFIER = '{SCRAM-SHA-256}SCRAM-SHA-256$4096:W22ZaJ0SNY7soEsUEjb6gQ=='
        . '$WG5d8oPm3OtcPnkdi4Uo7BkeZkBFzpcXkuLmtbsT4qY=:wfPLwcE6nTWhTAmQ7tl2KeoiWGPlZqQxSrmfPwDl2dU=';

    private CredentialHashFloor $subject;

    protected function setUp(): void
    {
        $this->subject = new CredentialHashFloor(new PasswordHashLimits());
    }

    #[DataProvider('meetingProvider')]
    public function test_a_hash_at_or_above_the_minimum_cost_meets_it(string $password): void
    {
        self::assertTrue($this->subject->meets($password));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function meetingProvider(): iterable
    {
        yield 'argon2id at the minimum cost' => [self::ARGON2ID_AT_THE_FLOOR];
        yield 'argon2id as PHP hashes by default' => ['{ARGON2}' . password_hash(
            'a-secret',
            PASSWORD_ARGON2ID,
        )];
        yield 'argon2id with more memory and fewer passes' => ['{ARGON2}' . password_hash(
            'a-secret',
            PASSWORD_ARGON2ID,
            [
                'memory_cost' => 65536,
                'time_cost' => 2,
                'threads' => 1,
            ],
        )];
        yield 'bcrypt at the minimum cost' => ['{BCRYPT}' . password_hash(
            'a-secret',
            PASSWORD_BCRYPT,
            ['cost' => 10],
        )];
        yield 'SHA-512 crypt naming no rounds' => ['{CRYPT}' . crypt(
            'a-secret',
            '$6$saltsaltsalt$',
        )];
        yield 'SHA-256 crypt naming no rounds' => [self::SHA256_CRYPT];
        yield 'a scheme named in lower case' => ['{argon2}' . substr(
            self::ARGON2ID_AT_THE_FLOOR,
            8,
        )];
    }

    #[DataProvider('failingProvider')]
    public function test_a_hash_below_the_minimum_cost_or_malformed_fails_it(string $password): void
    {
        self::assertFalse($this->subject->meets($password));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function failingProvider(): iterable
    {
        yield 'argon2id below the minimum memory' => [self::ARGON2ID_CHEAP];
        yield 'argon2id with enough memory but too little work' => ['{ARGON2}' . password_hash(
            'a-secret',
            PASSWORD_ARGON2ID,
            [
                'memory_cost' => 7168,
                'time_cost' => 1,
                'threads' => 1,
            ],
        )];
        yield 'argon2i' => ['{ARGON2}' . password_hash(
            'a-secret',
            PASSWORD_ARGON2I,
        )];
        yield 'argon2id with nothing after its name' => ['{ARGON2}$argon2id$garbage'];
        yield 'bcrypt below the minimum cost' => ['{BCRYPT}' . password_hash(
            'a-secret',
            PASSWORD_BCRYPT,
            ['cost' => 4],
        )];
        yield 'SHA-512 crypt below the minimum rounds' => [self::SHA512_CRYPT_1000_ROUNDS];
        yield 'SHA-512 crypt rounds spelled with a leading zero' => ['{CRYPT}$6$rounds=05000$saltsaltsalt$ZNd8TG8Z'
            . 'Pfr9b1qgG03NDEqhCAaPLD4/chwx6ODxZDbu9qnT0ybILqto/AMKnZQ8imYdbu/9ttXvE2V57cnSO/'];
        yield 'SHA-512 crypt holding a SHA-256 digest' => [str_replace(
            '$5$',
            '$6$',
            self::SHA256_CRYPT,
        )];
        yield 'a hash followed by a newline' => [self::ARGON2ID_AT_THE_FLOOR . "\n"];
        yield 'argon2id memory spelled with a leading zero' => [str_replace(
            'm=7168',
            'm=07168',
            self::ARGON2ID_AT_THE_FLOOR,
        )];
        yield 'argon2id with no threads' => [str_replace(
            'p=1',
            'p=0',
            self::ARGON2ID_AT_THE_FLOOR,
        )];
        yield 'argon2id of an unknown version' => [str_replace(
            'v=19',
            'v=99',
            self::ARGON2ID_AT_THE_FLOOR,
        )];
        yield 'argon2id with a short salt' => [str_replace(
            'd3lBQTQ2TS9KV3lvNzRPUg',
            'c2FsdA',
            self::ARGON2ID_AT_THE_FLOOR,
        )];
        yield 'argon2id with a truncated digest' => [substr(
            self::ARGON2ID_AT_THE_FLOOR,
            0,
            -1,
        )];
        yield 'salted SHA-1' => ['{SSHA}x4YEGdfI4i0qROaY3NTHCmwSJY5zYWx0'];
        yield 'MD5 crypt' => ['{CRYPT}$1$saltsalt$qjXMvbEw8oaL.CzflDugX/'];
        yield 'cleartext' => ['a-secret'];
        yield 'an empty value' => [''];
    }

    public function test_a_scram_verifier_meets_a_nodes_floor_but_not_the_managers(): void
    {
        self::assertSame(
            [
                false,
                true,
            ],
            [
                $this->subject->meets(self::SCRAM_VERIFIER),
                $this->subject->meetsForNode(self::SCRAM_VERIFIER),
            ],
        );
    }

    public function test_a_hash_meeting_the_floor_meets_a_nodes_floor(): void
    {
        self::assertTrue($this->subject->meetsForNode(self::ARGON2ID_AT_THE_FLOOR));
    }

    #[DataProvider('failingNodeProvider')]
    public function test_a_node_password_below_the_floor_or_malformed_fails_it(string $password): void
    {
        self::assertFalse($this->subject->meetsForNode($password));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function failingNodeProvider(): iterable
    {
        yield 'a SCRAM verifier below the minimum iterations' => [str_replace(
            '$4096:',
            '$4095:',
            self::SCRAM_VERIFIER,
        )];
        yield 'a SCRAM verifier of another hash' => [str_replace(
            '}SCRAM-SHA-256$',
            '}SCRAM-SHA-1$',
            self::SCRAM_VERIFIER,
        )];
        yield 'a malformed SCRAM verifier' => ['{SCRAM-SHA-256}SCRAM-SHA-256$4096:garbage'];
        yield 'argon2id below the minimum memory' => [self::ARGON2ID_CHEAP];
        yield 'cleartext' => ['a-secret'];
    }

    public function test_lowered_minimums_admit_a_cheaper_hash(): void
    {
        $floor = new CredentialHashFloor(new PasswordHashLimits(
            minArgon2Memory: 8,
            minArgon2MemoryPasses: 8,
        ));

        self::assertTrue($floor->meets(self::ARGON2ID_CHEAP));
    }
}
