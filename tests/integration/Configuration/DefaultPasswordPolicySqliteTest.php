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
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Ldif\Loader\StringLdifLoader;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageScheme;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Config\InitialSettings;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Initialization\DirectoryPreparationInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

use function file_exists;
use function sys_get_temp_dir;
use function tempnam;
use function unlink;

/**
 * Stores the default password policy in a database that each start and offline write opens afresh.
 */
final class DefaultPasswordPolicySqliteTest extends TestCase
{
    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private const USER = <<<LDIF
        dn: dc=foo,dc=bar
        objectClass: domain
        dc: foo

        dn: cn=user,dc=foo,dc=bar
        objectClass: person
        cn: user
        sn: user
        userPassword: a-long-enough-secret
        LDIF;

    private const SHORTER_MINIMUM = <<<LDIF
        dn: cn=default,cn=password policies,cn=shared
        changetype: modify
        replace: pwdMinLength
        pwdMinLength: 8
        -
        LDIF;

    private const CLEAR_DEFAULT = <<<LDIF
        dn: cn=password,cn=shared
        changetype: modify
        replace: freeDSxPasswordDefaultPolicy
        -

        LDIF;

    private const NO_DEFAULT = self::CLEAR_DEFAULT . <<<LDIF

        dn: cn=default,cn=password policies,cn=shared
        changetype: delete
        LDIF;

    private string $path;

    protected function setUp(): void
    {
        $path = tempnam(
            sys_get_temp_dir(),
            'freedsx_default_policy_',
        );
        self::assertIsString($path);
        $this->path = $path;
    }

    protected function tearDown(): void
    {
        foreach (['', '-wal', '-shm'] as $suffix) {
            if (file_exists($this->path . $suffix)) {
                unlink($this->path . $suffix);
            }
        }
    }

    public function test_a_server_told_nothing_about_passwords_stores_the_standard_policy_as_its_default(): void
    {
        $this->start(new InitialSettings());

        self::assertSame(
            ['12', ConfigDn::DefaultPasswordPolicy->value],
            [
                $this->storedMinLength(),
                $this->storedDefault(),
            ],
        );
    }

    public function test_a_policy_changed_in_the_directory_is_kept_by_a_restart(): void
    {
        $this->start(new InitialSettings());
        $this->replay(self::SHORTER_MINIMUM);

        $this->start(new InitialSettings());

        self::assertSame(
            '8',
            $this->storedMinLength(),
        );
    }

    public function test_a_default_removed_from_the_directory_stays_removed_after_a_restart(): void
    {
        $this->start(new InitialSettings());
        $this->replay(self::NO_DEFAULT);

        $this->start(new InitialSettings());

        self::assertSame(
            [null, null],
            [
                $this->storedMinLength(),
                $this->storedDefault(),
            ],
        );
    }

    public function test_a_server_started_without_a_policy_stays_without_one_once_the_default_is_cleared(): void
    {
        $this->start((new InitialSettings())->setPasswordPolicy(null));
        $this->replay(self::CLEAR_DEFAULT);

        $this->start(new InitialSettings());

        self::assertNull($this->storedDefault());
    }

    public function test_a_server_starts_with_a_default_that_is_missing_and_an_offline_replay_clears_it(): void
    {
        $this->start(new InitialSettings());
        Container::forServer($this->options(new InitialSettings()))
            ->get(WriteEntryInterface::class)
            ->remove(ConfigDn::DefaultPasswordPolicy->dn()->normalize());

        $this->start((new InitialSettings())->setPasswordPolicy(new PasswordPolicy()));
        $this->replay(self::CLEAR_DEFAULT);

        self::assertNull($this->storedDefault());
    }

    public function test_an_offline_replay_hashes_under_the_configured_policy_before_any_is_stored(): void
    {
        $server = new LdapServer($this->options((new InitialSettings())->setPasswordPolicy(
            new PasswordPolicy(storageScheme: PasswordStorageScheme::Ssha),
        )));

        $server->applyChanges(new StringLdifLoader(self::USER));

        self::assertStringStartsWith(
            PasswordStorageScheme::Ssha->value,
            (string) $this->stored(self::USER_DN)
                ?->get('userPassword')
                ?->firstValue(),
        );
    }

    private function start(InitialSettings $initial): void
    {
        Container::forServer($this->options($initial))
            ->get(DirectoryPreparationInterface::class)
            ->prepareToServe();
    }

    private function replay(string $ldif): void
    {
        (new LdapServer($this->options(new InitialSettings())))
            ->applyChanges(new StringLdifLoader($ldif));
    }

    private function storedMinLength(): ?string
    {
        return $this->stored(ConfigDn::DefaultPasswordPolicy->value)
            ?->get('pwdMinLength')
            ?->firstValue();
    }

    private function storedDefault(): ?string
    {
        return $this->stored(ConfigDn::Password->value)
            ?->get(PasswordPolicyOid::NAME_FREEDSX_PASSWORD_DEFAULT_POLICY)
            ?->firstValue();
    }

    private function stored(string $dn): ?Entry
    {
        return Container::forServer($this->options(new InitialSettings()))
            ->get(ReadEntryInterface::class)
            ->find((new Dn($dn))->normalize());
    }

    private function options(InitialSettings $initial): ServerOptions
    {
        return new ServerOptions(
            TestServerOptions::database(PdoConfig::forSqlite($this->path)),
            initialSettings: $initial,
        );
    }
}
