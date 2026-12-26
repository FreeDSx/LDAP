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
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Ldif\Loader\StringLdifLoader;
use FreeDSx\Ldap\Ldif\Output\StringLdifOutput;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Export\DumpOptions;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Initialization\DirectoryPreparationInterface;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\ThrowawaySqliteDatabase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

/**
 * Restores a dump whose users are assigned a shared policy, which the dump itself leaves out, into a new database.
 */
final class SharedPolicyRestoreSqliteTest extends TestCase
{
    private const STAFF_DN = 'cn=staff,' . ConfigDn::PasswordPolicies->value;

    private const POLICY_LDIF = <<<LDIF
        dn: cn=staff,cn=password policies,cn=shared
        changetype: add
        objectClass: freeDSxServerConfig
        objectClass: pwdPolicy
        cn: staff
        pwdAttribute: userPassword
        LDIF;

    private const USER_LDIF = <<<LDIF
        dn: dc=foo,dc=bar
        objectClass: domain
        dc: foo

        dn: cn=user,dc=foo,dc=bar
        objectClass: person
        cn: user
        sn: User
        freeDSxPasswordPolicy: cn=staff,cn=password policies,cn=shared
        LDIF;

    private ThrowawaySqliteDatabase $source;

    private ThrowawaySqliteDatabase $target;

    protected function setUp(): void
    {
        $this->source = ThrowawaySqliteDatabase::create();
        $this->target = ThrowawaySqliteDatabase::create();

        self::start($this->source);
        self::server($this->source)
            ->applyChanges(new StringLdifLoader(self::POLICY_LDIF))
            ->seed(new StringLdifLoader(self::USER_LDIF));
    }

    protected function tearDown(): void
    {
        $this->source->drop();
        $this->target->drop();
    }

    public function test_an_assignment_is_restored_once_its_policy_is(): void
    {
        $policies = $this->dump(
            (new DumpOptions())
                ->setBaseDn(ConfigDn::PasswordPolicies->dn())
                ->setFilter(Filters::and(
                    Filters::equal(
                        'objectClass',
                        'pwdPolicy',
                    ),
                    Filters::not(Filters::equal(
                        'cn',
                        'default',
                    )),
                )),
        );

        self::start($this->target);
        self::server($this->target)
            ->applyChanges(new StringLdifLoader($policies))
            ->seed(new StringLdifLoader($this->dump(new DumpOptions())));

        self::assertSame(
            self::STAFF_DN,
            Container::forServer(self::options($this->target))
                ->get(ReadEntryInterface::class)
                ->find(new Dn('cn=user,dc=foo,dc=bar'))
                ?->get('freeDSxPasswordPolicy')
                ?->firstValue(),
        );
    }

    public function test_an_assignment_restored_ahead_of_its_policy_is_refused(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);
        $this->expectExceptionMessage('names an entry that does not exist');

        self::server($this->target)->seed(new StringLdifLoader($this->dump(new DumpOptions())));
    }

    private function dump(DumpOptions $options): string
    {
        $output = new StringLdifOutput();
        self::server($this->source)->dump(
            $output,
            $options,
        );

        return $output->getLdif();
    }

    private static function start(ThrowawaySqliteDatabase $database): void
    {
        Container::forServer(self::options($database))
            ->get(DirectoryPreparationInterface::class)
            ->prepareToServe();
    }

    private static function server(ThrowawaySqliteDatabase $database): LdapServer
    {
        return new LdapServer(self::options($database));
    }

    private static function options(ThrowawaySqliteDatabase $database): ServerOptions
    {
        return new ServerOptions(TestServerOptions::database($database->config()));
    }
}
