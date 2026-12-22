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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Write\Operation;

use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Write\Operation\StoredPassword;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\ManagerToken;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class StoredPasswordTest extends TestCase
{
    use ServerContainerTrait;

    private const NODE_DN = 'cn=edge1,' . ConfigDn::Nodes->value;

    private const MANAGER_DN = ConfigDn::Manager->value;

    private const WEAK = '{SSHA}x4YEGdfI4i0qROaY3NTHCmwSJY5zYWx0';

    private const STRONG = '{ARGON2}$argon2id$v=19$m=7168,t=5,p=1$d3lBQTQ2TS9KV3lvNzRPUg'
        . '$DFq7FW/Cl1hkmIUILHM1Rens4u6n+iE2fxWzRQbwrKI';

    private const SCRAM_VERIFIER = '{SCRAM-SHA-256}SCRAM-SHA-256$4096:W22ZaJ0SNY7soEsUEjb6gQ=='
        . '$WG5d8oPm3OtcPnkdi4Uo7BkeZkBFzpcXkuLmtbsT4qY=:wfPLwcE6nTWhTAmQ7tl2KeoiWGPlZqQxSrmfPwDl2dU=';

    #[DataProvider('credentialDnProvider')]
    public function test_a_new_password_below_the_minimum_cost_on_a_credential_is_refused(string $dn): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->prepare(
            Entry::fromArray(
                $dn,
                ['userPassword' => [self::WEAK]],
            ),
            [],
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function credentialDnProvider(): iterable
    {
        yield 'the manager' => [self::MANAGER_DN];
        yield 'the manager spelled in another case' => ['CN=Manager,CN=Config'];
    }

    public function test_a_new_password_below_the_minimum_cost_under_an_attribute_option_is_refused(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->prepare(
            Entry::fromArray(
                self::MANAGER_DN,
                ['userPassword;binary' => [self::WEAK]],
            ),
            [],
        );
    }

    public function test_a_new_password_at_the_minimum_cost_on_a_credential_is_stored(): void
    {
        $entry = Entry::fromArray(
            self::MANAGER_DN,
            ['userPassword' => [self::STRONG]],
        );

        $this->prepare(
            $entry,
            [],
        );

        self::assertSame(
            [self::STRONG],
            $entry->get('userPassword')?->getValues(),
        );
    }

    public function test_a_scram_verifier_for_the_manager_is_refused(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->prepare(
            Entry::fromArray(
                self::MANAGER_DN,
                ['userPassword' => [self::SCRAM_VERIFIER]],
            ),
            [],
        );
    }

    public function test_a_cleartext_password_on_a_credential_is_hashed_at_the_minimum_cost(): void
    {
        $entry = Entry::fromArray(
            self::NODE_DN,
            ['userPassword' => ['a-node-secret-long-enough-for-a-node']],
        );

        $this->prepare(
            $entry,
            [],
        );

        self::assertStringStartsWith(
            '{ARGON2}$argon2id$',
            (string) $entry->get('userPassword')?->firstValue(),
        );
    }

    public function test_a_cleartext_password_on_a_credential_under_a_scheme_below_the_minimum_cost_is_refused(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->prepare(
            Entry::fromArray(
                self::MANAGER_DN,
                ['userPassword' => ['a-manager-secret']],
            ),
            [],
            TestServerOptions::cheaplyHashed(),
        );
    }

    public function test_a_password_below_the_minimum_cost_the_credential_already_held_is_kept(): void
    {
        $entry = Entry::fromArray(
            self::NODE_DN,
            [
                'userPassword' => [self::WEAK],
                'description' => ['an unrelated change'],
            ],
        );

        $this->prepare(
            $entry,
            [self::WEAK],
        );

        self::assertSame(
            [self::WEAK],
            $entry->get('userPassword')?->getValues(),
        );
    }

    public function test_an_entry_that_is_no_credential_keeps_a_password_below_the_minimum_cost(): void
    {
        $entry = Entry::fromArray(
            'cn=user,dc=foo,dc=bar',
            ['userPassword' => [self::WEAK]],
        );

        $this->prepare(
            $entry,
            [],
        );

        self::assertSame(
            [self::WEAK],
            $entry->get('userPassword')?->getValues(),
        );
    }

    /**
     * @param list<string> $heldBefore
     */
    private function prepare(
        Entry $entry,
        array $heldBefore,
        ?ServerOptions $options = null,
    ): void {
        /** @var StoredPassword $subject */
        $subject = $this->fromContainer(
            StoredPassword::class,
            options: $options ?? TestServerOptions::defaults(),
        );

        $subject->prepareForStorage(
            $entry,
            $heldBefore,
            new WriteContext(
                ManagerToken::of(BindToken::fromDn(self::MANAGER_DN)),
                new ControlBag(),
            ),
        );
    }
}
