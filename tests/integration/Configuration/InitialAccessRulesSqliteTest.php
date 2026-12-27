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
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Ldif\Loader\StringLdifLoader;
use FreeDSx\Ldap\Server\Config\InitialSettings;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessPreset;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRight;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRule;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessSubject;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessTarget;
use FreeDSx\Ldap\Server\Config\Stored\AccessSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\StoredAccessSettings;
use FreeDSx\Ldap\Server\Initialization\DirectoryPreparationInterface;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\ThrowawaySqliteDatabase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

use function array_column;
use function array_values;

/**
 * Stores the configured access rules in a database that each start and offline write opens afresh.
 */
final class InitialAccessRulesSqliteTest extends TestCase
{
    private const DELETE_RESETS = <<<LDIF
        dn: cn=resets,cn=access,cn=shared
        changetype: delete
        LDIF;

    private ThrowawaySqliteDatabase $database;

    protected function setUp(): void
    {
        $this->database = ThrowawaySqliteDatabase::create();
    }

    protected function tearDown(): void
    {
        $this->database->drop();
    }

    public function test_the_first_start_stores_the_configured_rules(): void
    {
        $this->start(
            self::resets(),
            self::hiding('hide phones'),
        );

        self::assertSame(
            ['hide phones', 'resets'],
            $this->servedNames(),
        );
    }

    public function test_a_rule_deleted_from_the_directory_stays_deleted_after_a_restart(): void
    {
        $this->start(
            self::resets(),
            self::hiding('hide phones'),
        );
        (new LdapServer($this->options()))->applyChanges(new StringLdifLoader(self::DELETE_RESETS));

        $this->start(
            self::resets(),
            self::hiding('hide phones'),
        );

        self::assertSame(
            ['hide phones'],
            $this->servedNames(),
        );
    }

    public function test_a_replica_stores_none_of_its_own(): void
    {
        $this->start();

        Container::forServer($this->options(self::resets())->setReplicationConfig(TestServerOptions::replicaRole()))
            ->get(DirectoryPreparationInterface::class)
            ->prepareToServe();

        self::assertSame(
            [],
            $this->servedNames(),
        );
    }

    private static function resets(): AccessRule
    {
        return AccessRule::preset(
            'resets',
            order: 20,
            presets: [AccessPreset::PasswordReset],
        )
            ->to(AccessSubject::group('cn=helpdesk,dc=foo,dc=bar'))
            ->on(AccessTarget::subtree('ou=people,dc=foo,dc=bar'));
    }

    private static function hiding(string $name): AccessRule
    {
        return AccessRule::deny(
            $name,
            order: 10,
            rights: [AccessRight::Read],
        )
            ->to(AccessSubject::anyone())
            ->on(AccessTarget::everyEntry())
            ->forAttributes('telephoneNumber');
    }

    private function start(AccessRule ...$rules): void
    {
        Container::forServer($this->options(...$rules))
            ->get(DirectoryPreparationInterface::class)
            ->prepareToServe();
    }

    /**
     * @return list<string>
     */
    private function servedNames(): array
    {
        $settings = Container::forServer($this->options())
            ->get(StoredAccessSettings::class)
            ->current();

        return array_column(
            $settings?->getRules() ?? [],
            'name',
        );
    }

    private function options(AccessRule ...$rules): ServerOptions
    {
        return new ServerOptions(
            TestServerOptions::database($this->database->config()),
            initialSettings: (new InitialSettings())->setAccess(new AccessSettings(
                rules: array_values($rules),
            )),
        );
    }
}
