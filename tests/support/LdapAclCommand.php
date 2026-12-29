<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap;

use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Ldif\Loader\FileLdifLoader;
use FreeDSx\Ldap\Schema\LdifSchemaSource;
use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\Server\Config\NetworkConfig;
use FreeDSx\Ldap\Server\Config\SchemaConfig;
use FreeDSx\Ldap\Server\Config\Stored\AccessSettings;
use FreeDSx\Ldap\Server\Config\Stored\Limit\SearchLimitRule;
use FreeDSx\Ldap\Server\Config\Stored\Rule\RuleSubject;
use FreeDSx\Ldap\Server\Config\Stored\SearchLimitSettings;
use FreeDSx\Ldap\Server\SearchLimits;
use FreeDSx\Ldap\ServerOptions;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Tests\Support\FreeDSx\Ldap\Seed\AclSeedRules;
use Tests\Support\FreeDSx\Ldap\Server\Command\RunnerOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

class LdapAclCommand extends Command
{
    use ConsoleOptionsTrait;

    public const SECRET_CODE = 'S3CR3T-alice';

    /**
     * An identity that may modify its own entry but may not search it, so read policy and write policy diverge.
     */
    public const HIDDEN_DN = 'cn=hidden,ou=people,dc=foo,dc=bar';

    public const HIDDEN_PASSWORD = 'hiddenpass';

    /**
     * A stored entry only an administrator may search, to compare with the name beside it that is not stored.
     */
    public const VAULTED_DN = 'cn=vaulted,ou=vault,dc=foo,dc=bar';

    public const UNSTORED_VAULTED_DN = 'cn=unstored,ou=vault,dc=foo,dc=bar';

    /**
     * Holds every attribute write under ou=people that "*" covers, which leaves out userPassword.
     */
    public const DELEGATE_DN = 'cn=delegate,dc=foo,dc=bar';

    public const DELEGATE_PASSWORD = 'delegatepass';

    /**
     * Holds a read-denied givenName, the only value a filter on its supertype name could match it by.
     */
    public const NICKNAMED_DN = 'cn=nicknamed,dc=foo,dc=bar';

    /**
     * Carries one attribute per spelled-member group, each denied to that group's members.
     */
    public const SPELLED_TARGET_DN = 'cn=spelled-target,dc=foo,dc=bar';

    /**
     * Carries one attribute per rule whose configured DNs name a type by an alias or OID, each decided for cn=user.
     */
    public const CONFIGURED_SPELLING_DN = 'cn=configured-spelling,dc=foo,dc=bar';

    /**
     * The manager's name with its naming type spelled by an alias, which binds once spelled by primary names.
     */
    public const MANAGER_ALIAS_DN = 'commonName=manager,cn=config';

    public const MANAGER_PASSWORD = 'managerpass';

    /**
     * Held to one entry per search by a limit rule naming it commonName=limited.
     */
    public const LIMITED_DN = 'cn=limited,dc=foo,dc=bar';

    public const LIMITED_PASSWORD = 'limitedpass';

    /**
     * Names cn=user by the numeric OID of cn.
     */
    public const OID_MEMBER_GROUP_DN = 'cn=blocked-oid,dc=foo,dc=bar';

    /**
     * Names cn=user by an alias of cn.
     */
    public const ALIAS_MEMBER_GROUP_DN = 'cn=blocked-alias,dc=foo,dc=bar';

    /**
     * Names cn=user by the numeric OID of cn through uniqueMember.
     */
    public const UNIQUE_MEMBER_GROUP_DN = 'cn=blocked-unique,dc=foo,dc=bar';

    /**
     * Names the renamee through uniqueMember to show the group still names it after a rename.
     */
    public const RENAMED_UNIQUE_MEMBER_GROUP_DN = 'cn=blocked-unique-renamed,dc=foo,dc=bar';

    public const UNIQUE_RENAMEE_DN = 'cn=unique-renamee,ou=people,dc=foo,dc=bar';

    public const UNIQUE_RENAMEE_PASSWORD = 'delegatepass';

    /**
     * Seeded without cn=user, so a test can add it over the wire.
     */
    public const LATE_MEMBER_GROUP_DN = 'cn=blocked-late,dc=foo,dc=bar';

    /**
     * Holds cn=user only through groups nested in it, one of them nested back in the group.
     */
    public const NESTED_GROUP_DN = 'cn=nested-outer,dc=foo,dc=bar';

    /**
     * Holds cn=delegate, the only identity granted a write of the staff notes.
     */
    public const NOTE_WRITERS_GROUP_DN = 'cn=note-writers,dc=foo,dc=bar';

    public const STAFF_NOTES_DN = 'cn=staff-notes,dc=foo,dc=bar';

    /**
     * Holds the nicknamed entry, whose memberOf no one may read, beside two members whose memberOf is readable.
     */
    public const QUIET_GROUP_DN = 'cn=quiet-members,dc=foo,dc=bar';

    /**
     * Created and removed by tests verifying that a member read-deny applies through distinguishedName.
     */
    public const PRIVATE_MEMBERS_GROUP_DN = 'cn=private-members,dc=foo,dc=bar';

    /**
     * The manager password hashed with argon2id at the minimum cost.
     */
    private const MANAGER_PASSWORD_HASH = '{ARGON2}$argon2id$v=19$m=7168,t=5,p=1$YkNIVHo2OWZLRVMxTjd0MQ'
        . '$FcO6m8CTWk4xi1lxXio6pDw2cvjLAscSjdCyU50a7nA';

    /**
     * Defines secretCode and a confidential descendant of a readable supertype, the way an operator would load them.
     */
    private const SECRET_CODE_SCHEMA = __DIR__ . '/../resources/schema/acl-secret-code.ldif';

    private const SEED_LDIF = __DIR__ . '/../resources/seed/acl-seed.ldif';

    protected function configure(): void
    {
        $this
            ->setName('ldap-acl')
            ->setDescription('Run the test LDAP server with ACL rules')
            ->addOption(
                'transport',
                null,
                InputOption::VALUE_REQUIRED,
                'Transport type (tcp, unix)',
                'tcp',
            );
        (new RunnerOptionGroup())->define($this);
    }

    protected function execute(
        InputInterface $input,
        OutputInterface $output,
    ): int {
        $transport = $this->getStringOption($input, 'transport');

        $network = (new NetworkConfig())
            ->setPort(TestWorker::port())
            ->setTransport($transport)
            ->setSocketAcceptTimeout(0.1);

        $dbPath = TestWorker::path('acl.sqlite');

        foreach ([$dbPath, $dbPath . '-wal', $dbPath . '-shm'] as $path) {
            if (file_exists($path)) {
                unlink($path);
            }
        }

        $serverOptions = (new ServerOptions(
            DatabaseConfig::forSqlite(
                $dbPath,
                ['dc=foo,dc=bar'],
            ),
            networkConfig: $network,
            schemaConfig: (new SchemaConfig())->addSource(
                new LdifSchemaSource(self::SECRET_CODE_SCHEMA),
            ),
            initialSettings: TestServerOptions::withoutPolicy()
                ->setManagerPassword(self::MANAGER_PASSWORD_HASH)
                ->setAccess(new AccessSettings(
                    administratorGroups: ['cn=admins,dc=foo,dc=bar'],
                    rules: AclSeedRules::rules(),
                ))
                ->setSearchLimits(new SearchLimitSettings(rules: [
                    SearchLimitRule::for(
                        'limited',
                        order: 10,
                        limits: new SearchLimits(maxSearchSize: 1),
                    )->to(RuleSubject::user('commonName=limited,dc=foo,dc=bar')),
                ])),
        ))->setOnServerReady(fn() => fwrite(STDOUT, 'server starting...' . PHP_EOL));

        (new RunnerOptionGroup())->apply(
            $input,
            $serverOptions,
        );
        $container = Container::forServer($serverOptions);
        $server = new LdapServer(
            $serverOptions,
            $container,
        );

        $server->seed(new FileLdifLoader(self::SEED_LDIF));
        $server->run();

        return Command::SUCCESS;
    }
}
