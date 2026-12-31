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

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\RecordRefusedException;
use FreeDSx\Ldap\Exception\UnreadableEntryException;
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Ldif\Loader\StringLdifLoader;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\SchemaValidationMode;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Import\SeedOptions;
use FreeDSx\Ldap\Server\Backend\Write\Replay\ReplayOptions;
use FreeDSx\Ldap\Server\Config\Stored\PasswordSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\AccessRuleEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Integration\FreeDSx\Ldap\Configuration\Concern\StoredConfigurationTrait;
use Tests\Support\FreeDSx\Ldap\Schema\FixedSchemaSource;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\AccessRuleFixture;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\LimitRuleFixture;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

/**
 * Seeds and replays offline against a database a server has served, holding the writes to the settings it stores.
 */
final class OfflineStoredSettingsSqliteTest extends TestCase
{
    use StoredConfigurationTrait;

    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private const TWO_PASSWORDS_LDIF = <<<LDIF
        dn: dc=foo,dc=bar
        objectClass: domain
        dc: foo

        dn: cn=user,dc=foo,dc=bar
        objectClass: person
        cn: user
        sn: user
        userPassword: first-secret
        userPassword: second-secret
        LDIF;

    private const REPAIR_LDIF = <<<LDIF
        dn: cn=password,cn=shared
        changetype: modify
        replace: freeDSxPasswordMaxValues
        freeDSxPasswordMaxValues: 2
        -
        LDIF;

    public function test_an_offline_seed_holds_to_a_password_maximum_the_directory_raised(): void
    {
        $this->serveOnce();
        $this->storeMaximum('2');

        $this->server(1)->seedEntries(self::twoPasswordEntries());

        self::assertSame(
            2,
            $this->storedPasswordCount(),
        );
    }

    public function test_an_offline_seed_holds_to_a_password_maximum_the_directory_lowered(): void
    {
        $this->serveOnce();
        $this->storeMaximum('1');

        try {
            $this->server(2)->seedEntries(self::twoPasswordEntries());
            self::fail('A second password over the stored maximum should have been refused.');
        } catch (RecordRefusedException $e) {
            self::assertSame(
                [ResultCode::CONSTRAINT_VIOLATION, self::USER_DN],
                [$e->getCode(), $e->getDn()->toString()],
            );
        }
    }

    public function test_an_offline_replay_holds_to_a_password_maximum_the_directory_raised(): void
    {
        $this->serveOnce();
        $this->storeMaximum('2');

        $this->server(1)->applyChanges(new StringLdifLoader(
            self::TWO_PASSWORDS_LDIF,
        ));

        self::assertSame(
            2,
            $this->storedPasswordCount(),
        );
    }

    public function test_an_offline_seed_of_a_database_never_served_holds_to_the_configured_password_maximum(): void
    {
        $this->server(2)->seedEntries(self::twoPasswordEntries());

        self::assertSame(
            2,
            $this->storedPasswordCount(),
        );
    }

    public function test_an_offline_replay_is_refused_while_a_stored_setting_cannot_be_read(): void
    {
        $this->serveOnce();
        $this->storeMaximum('many');

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('freeDSxPasswordMaxValues');

        $this->server(1)->applyChanges(new StringLdifLoader(self::REPAIR_LDIF));
    }

    public function test_an_offline_replay_ignoring_the_stored_settings_repairs_a_setting_that_cannot_be_read(): void
    {
        $this->serveOnce();
        $this->storeMaximum('many');

        $this->server(1)->applyChanges(
            new StringLdifLoader(self::REPAIR_LDIF),
            new ReplayOptions(ignoreStoredSettings: true),
        );

        self::assertSame(
            '2',
            $this->storedPasswordEntry()->get('freeDSxPasswordMaxValues')?->firstValue(),
        );
    }

    #[DataProvider('unreadableRuleProvider')]
    public function test_an_offline_replay_ignoring_the_stored_settings_deletes_a_rule_that_cannot_be_read(
        Entry $rule,
    ): void {
        $this->serveOnce();
        Container::forServer($this->options(1))
            ->get(WriteEntryInterface::class)
            ->store(EntryFixture::withUuid($rule));
        $delete = <<<LDIF
            dn: {$rule->getDn()->toString()}
            changetype: delete
            LDIF;
        $refusal = null;

        try {
            $this->server(1)->applyChanges(new StringLdifLoader($delete));
        } catch (InvalidArgumentException $e) {
            $refusal = $e;
        }

        $this->server(1)->applyChanges(
            new StringLdifLoader($delete),
            new ReplayOptions(ignoreStoredSettings: true),
        );

        self::assertInstanceOf(
            UnreadableEntryException::class,
            $refusal,
        );
        self::assertNull($this->stored($rule->getDn()->toString()));
    }

    /**
     * @return iterable<string, array{Entry}>
     */
    public static function unreadableRuleProvider(): iterable
    {
        yield 'an access rule denying an unknown right' => [AccessRuleFixture::deny(
            'from a later version',
            [AccessRuleEntry::RIGHT => ['teleport']],
        )];
        yield 'a search limit rule with a limit that is not a number' => [LimitRuleFixture::entry(
            'from a later version',
            [LimitRuleFixture::SIZE => ['some']],
        )];
    }

    public function test_an_offline_seed_ignoring_the_stored_settings_holds_to_the_configured_password_maximum(): void
    {
        $this->serveOnce();
        $this->storeMaximum('many');

        $this->server(2)->seedEntries(
            self::twoPasswordEntries(),
            new SeedOptions(ignoreStoredSettings: true),
        );

        self::assertSame(
            2,
            $this->storedPasswordCount(),
        );
    }

    /**
     * @param positive-int $maxPasswordValues
     */
    private function server(int $maxPasswordValues): LdapServer
    {
        return new LdapServer($this->options($maxPasswordValues));
    }

    private function serveOnce(): void
    {
        $this->start($this->options(1));
    }

    /**
     * Stores the maximum as a manager's change to the password entry would.
     */
    private function storeMaximum(string $maxValues): void
    {
        Container::forServer($this->options(1))
            ->get(WriteEntryInterface::class)
            ->store($this->storedPasswordEntry()->set(
                'freeDSxPasswordMaxValues',
                $maxValues,
            ));
    }

    private function storedPasswordEntry(): Entry
    {
        return $this->storedOrFail(ConfigDn::Password->value);
    }

    private function storedPasswordCount(): int
    {
        return $this->stored(self::USER_DN)
            ?->get('userPassword')
            ?->count() ?? 0;
    }

    /**
     * @return list<Entry>
     */
    private static function twoPasswordEntries(): array
    {
        return [
            Entry::fromArray(
                'dc=foo,dc=bar',
                [
                    'objectClass' => ['domain'],
                    'dc' => ['foo'],
                ],
            ),
            Entry::fromArray(
                self::USER_DN,
                [
                    'objectClass' => ['person'],
                    'cn' => ['user'],
                    'sn' => ['user'],
                    'userPassword' => ['first-secret', 'second-secret'],
                ],
            ),
        ];
    }

    /**
     * The schema lets userPassword hold two values, since its core cap of one holds in every validation mode.
     *
     * @param positive-int $maxPasswordValues
     */
    private function options(int $maxPasswordValues): ServerOptions
    {
        $options = $this->defaultOptions();
        $options->getSchemaConfig()
            ->setValidationMode(SchemaValidationMode::Off)
            ->addSource(FixedSchemaSource::withAttributeTypes(new AttributeType(
                oid: AttributeTypeOid::OID_USER_PASSWORD,
                names: [AttributeTypeOid::NAME_USER_PASSWORD],
                extensions: [AttributeType::EXTENSION_MAX_VALUES => ['2']],
            )));
        $options->getInitialSettings()->setPasswords(new PasswordSettings(maxPasswordValues: $maxPasswordValues));

        return $options;
    }
}
