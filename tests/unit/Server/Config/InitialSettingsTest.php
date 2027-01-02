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
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\Config\InitialSettings;
use FreeDSx\Ldap\Server\Config\Stored\AuthSettings;
use FreeDSx\Ldap\Server\Config\Stored\EntryLimitSettings;
use FreeDSx\Ldap\Server\Config\Stored\PasswordSettings;
use FreeDSx\Ldap\Server\Config\Stored\ReplicationSettings;
use FreeDSx\Ldap\Server\Config\Stored\SearchLimitSettings;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class InitialSettingsTest extends TestCase
{
    private const HASH = '{SHA}jLIjfQZ5yojbZGTqxg2pY0VROWQ=';

    private InitialSettings $subject;

    protected function setUp(): void
    {
        $this->subject = new InitialSettings(managerPassword: self::HASH);
    }

    public function test_the_standard_password_policy_is_given_by_default(): void
    {
        self::assertEquals(
            PasswordPolicy::standard(),
            $this->subject->getPasswordPolicy(),
        );
    }

    public function test_a_given_password_policy_takes_the_place_of_the_standard_one(): void
    {
        $policy = new PasswordPolicy();

        $this->subject->setPasswordPolicy($policy);

        self::assertSame(
            $policy,
            $this->subject->getPasswordPolicy(),
        );
    }

    public function test_no_password_policy_can_be_asked_for(): void
    {
        $this->subject->setPasswordPolicy(null);

        self::assertNull($this->subject->getPasswordPolicy());
    }

    public function test_the_manager_has_no_password_by_default(): void
    {
        self::assertNull((new InitialSettings())->getManagerPassword());
    }

    public function test_the_manager_password_can_be_taken_away(): void
    {
        $given = $this->subject->getManagerPassword();

        $this->subject->setManagerPassword(null);

        self::assertSame(
            [self::HASH, null],
            [$given, $this->subject->getManagerPassword()],
        );
    }

    public function test_every_group_holds_the_shipped_settings_by_default(): void
    {
        self::assertEquals(
            [
                new AuthSettings(),
                new PasswordSettings(),
                new SearchLimitSettings(),
                new EntryLimitSettings(),
                new ReplicationSettings(),
            ],
            self::groupsOf($this->subject),
        );
    }

    public function test_every_group_given_takes_the_place_of_the_shipped_one(): void
    {
        $groups = [
            new AuthSettings(allowAnonymous: true),
            new PasswordSettings(maxPasswordValues: 2),
            new SearchLimitSettings(maxSearchSize: 2),
            new EntryLimitSettings(maxAttributeValues: 20),
            new ReplicationSettings(pollInterval: 2.0),
        ];
        [$auth, $passwords, $searchLimits, $entryLimits, $replication] = $groups;

        $this->subject
            ->setAuth($auth)
            ->setPasswords($passwords)
            ->setSearchLimits($searchLimits)
            ->setEntryLimits($entryLimits)
            ->setReplication($replication);

        self::assertSame(
            $groups,
            self::groupsOf($this->subject),
        );
    }

    public function test_removing_a_schema_that_was_never_added_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);

        $this->subject->removeSchema('acme');
    }

    public function test_a_schema_is_removed_by_its_name_in_a_different_case(): void
    {
        $this->subject->removeSchema('NIS');

        self::assertSame(
            [],
            $this->subject->getSchemas(),
        );
    }

    #[DataProvider('refusedSchemaNameProvider')]
    public function test_a_schema_is_refused_with(string $name): void
    {
        $this->subject->addSchema(
            'acme',
            SchemaResource::Core,
        );

        $this->expectException(InvalidArgumentException::class);

        $this->subject->addSchema(
            $name,
            SchemaResource::Core,
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function refusedSchemaNameProvider(): iterable
    {
        yield 'no name' => [''];
        yield 'the name of another in a different case' => ['ACME'];
    }

    /**
     * @return list<object>
     */
    private static function groupsOf(InitialSettings $settings): array
    {
        return [
            $settings->getAuth(),
            $settings->getPasswords(),
            $settings->getSearchLimits(),
            $settings->getEntryLimits(),
            $settings->getReplication(),
        ];
    }
}
