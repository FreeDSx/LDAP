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
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Initialization\DirectoryPreparationInterface;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

use function file_exists;
use function sys_get_temp_dir;
use function tempnam;
use function unlink;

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

    private string $source;

    private string $target;

    protected function setUp(): void
    {
        $this->source = self::newDatabase();
        $this->target = self::newDatabase();

        self::start($this->source);
        self::server($this->source)
            ->applyChanges(new StringLdifLoader(self::POLICY_LDIF))
            ->seed(new StringLdifLoader(self::USER_LDIF));
    }

    protected function tearDown(): void
    {
        foreach ([$this->source, $this->target] as $path) {
            foreach (['', '-wal', '-shm'] as $suffix) {
                if (file_exists($path . $suffix)) {
                    unlink($path . $suffix);
                }
            }
        }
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

    private static function newDatabase(): string
    {
        $path = tempnam(
            sys_get_temp_dir(),
            'freedsx_policy_restore_',
        );
        self::assertIsString($path);

        return $path;
    }

    private static function start(string $path): void
    {
        Container::forServer(self::options($path))
            ->get(DirectoryPreparationInterface::class)
            ->prepareToServe();
    }

    private static function server(string $path): LdapServer
    {
        return new LdapServer(self::options($path));
    }

    private static function options(string $path): ServerOptions
    {
        return new ServerOptions(TestServerOptions::database(PdoConfig::forSqlite($path)));
    }
}
