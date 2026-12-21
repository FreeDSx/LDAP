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

namespace Tests\Unit\FreeDSx\Ldap\Protocol\Bind\Sasl\Scram;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Protocol\Bind\Sasl\Scram\ScramChoice;
use FreeDSx\Ldap\Server\Backend\Auth\SaslIdentity;
use FreeDSx\Sasl\Mechanism\HashAlgorithm;
use FreeDSx\Sasl\Mechanism\ScramCredential;
use PHPUnit\Framework\TestCase;

final class ScramChoiceTest extends TestCase
{
    private const USER_DN = 'cn=user,dc=example,dc=com';

    public function test_the_same_entry_holding_the_same_value_is_still_the_choice(): void
    {
        self::assertTrue($this->choiceOf('{CLEAR}pencil')->isStill(new SaslIdentity(
            ['{CLEAR}pencil'],
            new Dn('CN=User, DC=example, DC=com'),
        )));
    }

    public function test_a_recovered_secret_still_matching_is_still_the_choice(): void
    {
        $identity = new SaslIdentity(
            ['{CLEAR}pencil'],
            new Dn(self::USER_DN),
            'pencil',
        );

        self::assertTrue(ScramChoice::of(
            $this->credential(),
            $identity,
            'pencil',
        )->isStill($identity));
    }

    public function test_a_changed_value_is_no_longer_the_choice(): void
    {
        self::assertFalse($this->choiceOf('{CLEAR}pencil')->isStill(new SaslIdentity(
            ['{CLEAR}changed'],
            new Dn(self::USER_DN),
        )));
    }

    public function test_another_entry_holding_the_same_value_is_not_the_choice(): void
    {
        self::assertFalse($this->choiceOf('{CLEAR}pencil')->isStill(new SaslIdentity(
            ['{CLEAR}pencil'],
            new Dn('cn=other,dc=example,dc=com'),
        )));
    }

    public function test_a_mock_is_never_still_the_choice(): void
    {
        self::assertFalse(ScramChoice::mock($this->credential())->isStill(new SaslIdentity(
            ['{CLEAR}pencil'],
            new Dn(self::USER_DN),
        )));
    }

    public function test_an_unmatchable_credential_keeps_the_salt_and_iterations_but_not_the_keys(): void
    {
        $credential = $this->credential();
        $unmatchable = ScramChoice::mock($credential)->unmatchable();

        self::assertSame(
            [
                $credential->getSalt(),
                $credential->getIterations(),
            ],
            [
                $unmatchable->getSalt(),
                $unmatchable->getIterations(),
            ],
        );
        self::assertFalse($unmatchable->isPassword('pencil'));
    }

    private function choiceOf(string $stored): ScramChoice
    {
        return ScramChoice::of(
            $this->credential(),
            new SaslIdentity(
                [$stored],
                new Dn(self::USER_DN),
            ),
            $stored,
        );
    }

    private function credential(): ScramCredential
    {
        return ScramCredential::derive(
            HashAlgorithm::SHA256,
            'pencil',
            'salt',
            4096,
        );
    }
}
