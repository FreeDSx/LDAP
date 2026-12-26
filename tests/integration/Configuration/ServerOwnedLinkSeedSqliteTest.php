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

use FreeDSx\Ldap\Exception\RecordRefusedException;
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Ldif\Loader\StringLdifLoader;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\ThrowawaySqliteDatabase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

/**
 * Seeds a fresh database the way a restored dump would, before the server has ever built cn=config.
 */
final class ServerOwnedLinkSeedSqliteTest extends TestCase
{
    private const LINKING_LDIF = <<<LDIF
        dn: dc=foo,dc=bar
        objectClass: domain
        dc: foo
        seeAlso: cn=manager,cn=config
        LDIF;

    private const USER_LDIF = <<<LDIF
        dn: dc=foo,dc=bar
        objectClass: domain
        dc: foo

        dn: cn=user,dc=foo,dc=bar
        objectClass: person
        cn: user
        sn: User
        LDIF;

    private const MANAGER_POLICY_LDIF = <<<LDIF
        dn: cn=user,dc=foo,dc=bar
        changetype: modify
        replace: freeDSxPasswordPolicy
        freeDSxPasswordPolicy: cn=manager,cn=system policies,cn=config
        -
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

    public function test_seeding_an_entry_linking_into_the_configuration_tree_is_refused_naming_the_attribute(): void
    {
        try {
            (new LdapServer($this->options()))->seed(new StringLdifLoader(self::LINKING_LDIF));
            self::fail('Seeding a link into the configuration tree should have been refused.');
        } catch (RecordRefusedException $e) {
            self::assertSame(
                [
                    ResultCode::UNWILLING_TO_PERFORM,
                    'The attribute "seeAlso" cannot name an entry in a server-owned naming context '
                        . '(entry "dc=foo,dc=bar", LDIF line 1).',
                ],
                [
                    $e->getCode(),
                    $e->getMessage(),
                ],
            );
        }
    }

    public function test_an_offline_replay_putting_a_user_under_the_managers_policy_is_refused(): void
    {
        (new LdapServer($this->options()))->seed(new StringLdifLoader(self::USER_LDIF));

        $this->expectException(RecordRefusedException::class);
        $this->expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);
        $this->expectExceptionMessage('freeDSxPasswordPolicy');

        (new LdapServer($this->options()))->applyChanges(new StringLdifLoader(self::MANAGER_POLICY_LDIF));
    }

    private function options(): ServerOptions
    {
        return new ServerOptions(TestServerOptions::database($this->database->config()));
    }
}
