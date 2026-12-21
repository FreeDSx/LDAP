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

namespace Tests\Unit\FreeDSx\Ldap\Server\Config;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Config\PasswordHashLimits;
use PHPUnit\Framework\TestCase;

final class PasswordHashLimitsTest extends TestCase
{
    public function test_a_limit_below_one_is_refused_when_constructed(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The "bcryptCost" password hash limit must be at least 1.');

        // @phpstan-ignore argument.type
        new PasswordHashLimits(bcryptCost: 0);
    }

    public function test_the_scram_iteration_limit_defaults_to_a_million_and_can_be_lowered(): void
    {
        self::assertSame(
            [
                1_000_000,
                50_000,
            ],
            [
                (new PasswordHashLimits())->getScramIterations(),
                (new PasswordHashLimits())->setScramIterations(50_000)->getScramIterations(),
            ],
        );
    }

    public function test_a_limit_below_one_is_refused_when_set(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The "argon2Threads" password hash limit must be at least 1.');

        // @phpstan-ignore argument.type
        (new PasswordHashLimits())->setArgon2Threads(-1);
    }

    public function test_the_password_length_limit_defaults_to_512_bytes(): void
    {
        self::assertSame(
            512,
            (new PasswordHashLimits())->getMaxPasswordLength(),
        );
    }

    public function test_a_password_length_limit_below_a_generated_node_secret_is_refused_when_constructed(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The "maxPasswordLength" password hash limit must be at least 64.');

        new PasswordHashLimits(maxPasswordLength: 63);
    }

    public function test_a_password_length_limit_below_a_generated_node_secret_is_refused_when_set(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The "maxPasswordLength" password hash limit must be at least 64.');

        (new PasswordHashLimits())->setMaxPasswordLength(63);
    }

    public function test_a_password_length_limit_of_a_generated_node_secret_is_accepted(): void
    {
        self::assertSame(
            64,
            (new PasswordHashLimits())->setMaxPasswordLength(64)->getMaxPasswordLength(),
        );
    }

    public function test_the_minimum_costs_have_their_documented_defaults(): void
    {
        $limits = new PasswordHashLimits();

        self::assertSame(
            [
                5000,
                10,
                7168,
                35_840,
            ],
            [
                $limits->getMinShaCryptRounds(),
                $limits->getMinBcryptCost(),
                $limits->getMinArgon2Memory(),
                $limits->getMinArgon2MemoryPasses(),
            ],
        );
    }

    public function test_a_minimum_sha_crypt_round_count_below_what_crypt_computes_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The "minShaCryptRounds" password hash limit must be at least 1000.');

        (new PasswordHashLimits())->setMinShaCryptRounds(999);
    }

    public function test_a_minimum_bcrypt_cost_below_what_bcrypt_accepts_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The "minBcryptCost" password hash limit must be at least 4.');

        new PasswordHashLimits(minBcryptCost: 3);
    }

    public function test_the_minimum_costs_can_be_set(): void
    {
        $limits = (new PasswordHashLimits())
            ->setMinShaCryptRounds(10_000)
            ->setMinBcryptCost(12)
            ->setMinArgon2Memory(19_456)
            ->setMinArgon2MemoryPasses(38_912);

        self::assertSame(
            [
                10_000,
                12,
                19_456,
                38_912,
            ],
            [
                $limits->getMinShaCryptRounds(),
                $limits->getMinBcryptCost(),
                $limits->getMinArgon2Memory(),
                $limits->getMinArgon2MemoryPasses(),
            ],
        );
    }

    public function test_a_minimum_argon2_memory_below_what_argon2_accepts_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The "minArgon2Memory" password hash limit must be at least 8.');

        (new PasswordHashLimits())->setMinArgon2Memory(7);
    }
}
