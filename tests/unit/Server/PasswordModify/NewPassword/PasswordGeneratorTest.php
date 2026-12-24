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

namespace Tests\Unit\FreeDSx\Ldap\Server\PasswordModify\NewPassword;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Policy\DefaultPolicySource;
use FreeDSx\Ldap\Server\PasswordModify\NewPassword\PasswordGenerator;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyResolver;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordQualityRules;
use PHPUnit\Framework\TestCase;

use function strlen;

use const PHP_INT_MAX;

final class PasswordGeneratorTest extends TestCase
{
    public function test_a_password_is_generated_at_the_default_length_without_a_policy(): void
    {
        self::assertSame(
            16,
            strlen($this->generator()->generateFor(self::user())),
        );
    }

    public function test_a_password_is_generated_at_the_policy_minimum_length_when_it_is_longer(): void
    {
        self::assertSame(
            41,
            strlen($this->generator(41)->generateFor(self::user())),
        );
    }

    public function test_a_password_is_generated_at_the_default_length_when_the_policy_minimum_is_shorter(): void
    {
        self::assertSame(
            16,
            strlen($this->generator(8)->generateFor(self::user())),
        );
    }

    public function test_a_node_secret_is_generated_at_the_node_secret_length(): void
    {
        self::assertSame(
            64,
            strlen($this->generator()->generateFor(self::node())),
        );
    }

    public function test_a_node_secret_is_generated_at_the_policy_minimum_length_when_it_is_longer(): void
    {
        self::assertSame(
            80,
            strlen($this->generator(80)->generateFor(self::node())),
        );
    }

    public function test_each_generated_password_differs(): void
    {
        $generator = $this->generator();

        self::assertNotSame(
            $generator->generateFor(self::user()),
            $generator->generateFor(self::user()),
        );
    }

    public function test_a_policy_minimum_over_the_server_length_limit_is_refused_before_generating(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->generator(PHP_INT_MAX)->generateFor(self::user());
    }

    public function test_a_policy_minimum_over_the_policy_maximum_is_refused_before_generating(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->generator(
            32,
            24,
        )->generateFor(self::user());
    }

    /**
     * @param int<0, max>|null $minLength
     * @param int<0, max>|null $maxLength
     */
    private function generator(
        ?int $minLength = null,
        ?int $maxLength = null,
    ): PasswordGenerator {
        $policy = new PasswordPolicy(quality: new PasswordQualityRules(
            minLength: $minLength,
            maxLength: $maxLength,
        ));

        $backend = $this->createStub(ReadBackendInterface::class);

        return new PasswordGenerator(
            new PasswordPolicyResolver(
                $backend,
                new DefaultPolicySource(
                    $backend,
                    $policy,
                ),
            ),
            512,
        );
    }

    private static function user(): Entry
    {
        return Entry::fromArray('cn=user,dc=foo,dc=bar');
    }

    private static function node(): Entry
    {
        return Entry::fromArray('cn=edge1,' . ConfigDn::Nodes->value);
    }
}
