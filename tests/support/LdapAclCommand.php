<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap;

use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Ldif\Loader\FileLdifLoader;
use FreeDSx\Ldap\Schema\LdifSchemaSource;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\Preset\RulePresets;
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeAccess;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ConfidentialAccessRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\FilterAccessRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\Effect;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Target\Target;
use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\Server\Config\NetworkConfig;
use FreeDSx\Ldap\Server\Config\SchemaConfig;
use FreeDSx\Ldap\Server\SearchLimit\SearchLimitRule;
use FreeDSx\Ldap\Server\SearchLimit\SearchLimitRules;
use FreeDSx\Ldap\Server\SearchLimits;
use FreeDSx\Ldap\ServerOptions;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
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
     * Holds every attribute write under ou=people, so the userPassword deny is the only thing stopping it.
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
            initialSettings: TestServerOptions::withoutPolicy()->setManagerPassword(self::MANAGER_PASSWORD_HASH),
        ))
                ->setOnServerReady(fn() => fwrite(STDOUT, 'server starting...' . PHP_EOL))
                ->setSearchLimitRules((new SearchLimitRules())->withRules(
                    SearchLimitRule::for(
                        Subject::dn('commonName=limited,dc=foo,dc=bar'),
                        new SearchLimits(maxSearchSize: 1),
                    ),
                ))
                ->setAclRules(
                    (AclRules::fromEmpty())
                        ->replaceOperationRules(
                            OperationRule::allow(
                                Subject::group('cn=admins,dc=foo,dc=bar'),
                            ),
                            // Ahead of the blanket search grant, so this entry stays writable by its own identity
                            // while being unreadable to everyone but an administrator.
                            OperationRule::deny(
                                Subject::anyone(),
                                Target::dn(self::HIDDEN_DN),
                                OperationType::Search,
                            ),
                            OperationRule::deny(
                                Subject::anyone(),
                                Target::dn(self::VAULTED_DN),
                                OperationType::Search,
                            ),
                            OperationRule::deny(
                                Subject::anyone(),
                                Target::dn(self::UNSTORED_VAULTED_DN),
                                OperationType::Search,
                            ),
                            // Only bites if the member value spelled by OID is recognized as cn=user.
                            OperationRule::deny(
                                Subject::group(self::OID_MEMBER_GROUP_DN),
                                Target::dn(self::SPELLED_TARGET_DN),
                                OperationType::Compare,
                            ),
                            // Only bites if both configured DNs, spelled by an alias and an OID, are respelled.
                            OperationRule::deny(
                                Subject::dn('commonName=user,dc=foo,dc=bar'),
                                Target::dn('2.5.4.3=configured-spelling,dc=foo,dc=bar'),
                                OperationType::Compare,
                            ),
                            OperationRule::allow(
                                Subject::authenticated(),
                                Target::any(),
                                OperationType::Search,
                                OperationType::Compare,
                            ),
                            // A reserved destination, ahead of the rename grant below, so only the DN an entry
                            // lands on can refuse it.
                            OperationRule::deny(
                                Subject::anyone(),
                                Target::dn('cn=reserved,ou=people,dc=foo,dc=bar'),
                                OperationType::ModifyDn,
                            ),
                            OperationRule::allow(
                                Subject::authenticated(),
                                Target::subtree('ou=people,dc=foo,dc=bar'),
                                OperationType::ModifyDn,
                            ),
                            OperationRule::allow(
                                Subject::self(),
                                Target::any(),
                                OperationType::Modify,
                            ),
                            OperationRule::allow(
                                Subject::group(self::NOTE_WRITERS_GROUP_DN),
                                Target::dn(self::STAFF_NOTES_DN),
                                OperationType::Modify,
                            ),
                            OperationRule::deny(Subject::anyone()),
                        )
                        ->replaceAttributeRules(
                            // Each only bites if its group's member value, spelled another way, is recognized.
                            AttributeRule::deny(
                                Subject::group(self::OID_MEMBER_GROUP_DN),
                                Target::dn(self::SPELLED_TARGET_DN),
                                'description',
                            )->forRead(),
                            AttributeRule::deny(
                                Subject::group(self::ALIAS_MEMBER_GROUP_DN),
                                Target::dn(self::SPELLED_TARGET_DN),
                                'title',
                            )->forRead(),
                            AttributeRule::deny(
                                Subject::group(self::LATE_MEMBER_GROUP_DN),
                                Target::dn(self::SPELLED_TARGET_DN),
                                'street',
                            )->forRead(),
                            AttributeRule::deny(
                                Subject::group(self::NESTED_GROUP_DN),
                                Target::dn(self::SPELLED_TARGET_DN),
                                'physicalDeliveryOfficeName',
                            )->forRead(),
                            AttributeRule::deny(
                                Subject::group(
                                    self::UNIQUE_MEMBER_GROUP_DN,
                                    'uniqueMember',
                                ),
                                Target::dn(self::SPELLED_TARGET_DN),
                                'postalCode',
                            )->forRead(),
                            AttributeRule::deny(
                                Subject::group(
                                    self::RENAMED_UNIQUE_MEMBER_GROUP_DN,
                                    'uniqueMember',
                                ),
                                Target::dn(self::SPELLED_TARGET_DN),
                                'l',
                            )->forRead(),
                            // Each only bites if the one configured DN it spells another way is respelled.
                            AttributeRule::deny(
                                Subject::dn('commonName=user,dc=foo,dc=bar'),
                                Target::dn(self::CONFIGURED_SPELLING_DN),
                                'description',
                            )->forRead(),
                            AttributeRule::deny(
                                Subject::dn('cn=user,dc=foo,dc=bar'),
                                Target::dn('2.5.4.3=configured-spelling,dc=foo,dc=bar'),
                                'title',
                            )->forRead(),
                            AttributeRule::deny(
                                Subject::dn('cn=user,dc=foo,dc=bar'),
                                Target::subtree('commonName=configured-spelling,dc=foo,dc=bar'),
                                'street',
                            )->forRead(),
                            // An allow: a group that cannot be read makes a deny apply all the same.
                            AttributeRule::allow(
                                Subject::group('commonName=blocked-oid,dc=foo,dc=bar'),
                                Target::dn(self::CONFIGURED_SPELLING_DN),
                                'postalCode',
                            )->forRead(),
                            AttributeRule::deny(
                                Subject::anyone(),
                                Target::dn(self::CONFIGURED_SPELLING_DN),
                                'postalCode',
                            )->forRead(),
                            // Only lets the group in if its member attribute, named by OID, is respelled.
                            AttributeRule::allow(
                                Subject::group(
                                    self::OID_MEMBER_GROUP_DN,
                                    '2.5.4.31',
                                ),
                                Target::dn(self::CONFIGURED_SPELLING_DN),
                                'st',
                            )->forRead(),
                            AttributeRule::deny(
                                Subject::anyone(),
                                Target::dn(self::CONFIGURED_SPELLING_DN),
                                'st',
                            )->forRead(),
                            AttributeRule::deny(
                                Subject::dnSubtree('2.5.4.3=user,dc=foo,dc=bar'),
                                Target::dn(self::CONFIGURED_SPELLING_DN),
                                'l',
                            )->forRead(),
                            // Spelled with an alias, so the rule only bites if rule names are canonicalized.
                            AttributeRule::deny(
                                Subject::anyone(),
                                Target::dn(self::DELEGATE_DN),
                                'surname',
                            )->forRead(),
                            AttributeRule::deny(
                                Subject::anyone(),
                                Target::dn(self::NICKNAMED_DN),
                                'givenName',
                            )->forRead(),
                            // Only bites if a back-link, which no entry stores, is judged apart from the entry.
                            AttributeRule::deny(
                                Subject::anyone(),
                                Target::dn(self::NICKNAMED_DN),
                                'memberOf',
                            )->forRead(),
                            AttributeRule::deny(
                                Subject::anyone(),
                                Target::dn(self::PRIVATE_MEMBERS_GROUP_DN),
                                'member',
                            )->forRead(),
                            AttributeRule::deny(
                                Subject::anyone(),
                                Target::subtree('ou=people,dc=foo,dc=bar'),
                                'title',
                            )->forWrite(),
                            // Built through the public constructor with a mixed-case name, so the rule only bites
                            // if names are normalized wherever a rule is made.
                            new AttributeRule(
                                Effect::Deny,
                                Subject::anyone(),
                                Target::any(),
                                ['TelephoneNumber'],
                                AttributeAccess::Read,
                            ),
                            // Self may set its own password but never read it back.
                            AttributeRule::allow(
                                Subject::self(),
                                Target::any(),
                                'userPassword',
                            )->forWrite(),
                            AttributeRule::allow(
                                Subject::group('cn=admins,dc=foo,dc=bar'),
                                Target::any(),
                                'userPassword',
                            ),
                            AttributeRule::deny(
                                Subject::anyone(),
                                Target::any(),
                                'userPassword',
                            ),
                            // Writes are denied unless a rule allows them, so mirror the operation grants above.
                            AttributeRule::allow(
                                Subject::group('cn=admins,dc=foo,dc=bar'),
                                Target::any(),
                            )->forWrite(),
                            AttributeRule::allow(
                                Subject::self(),
                                Target::any(),
                            )->forWrite(),
                            // A rename writes the RDN attribute, so delegating renames means granting it too.
                            AttributeRule::allow(
                                Subject::authenticated(),
                                Target::subtree('ou=people,dc=foo,dc=bar'),
                                'cn',
                            )->forWrite(),
                            // Every attribute write under ou=people, still under the userPassword deny above.
                            AttributeRule::allow(
                                Subject::dn(self::DELEGATE_DN),
                                Target::subtree('ou=people,dc=foo,dc=bar'),
                            )->forWrite(),
                            AttributeRule::allow(
                                Subject::group(self::NOTE_WRITERS_GROUP_DN),
                                Target::dn(self::STAFF_NOTES_DN),
                                'description',
                            )->forWrite(),
                        )
                        // Reading userPassword or the password policy state needs a confidential grant.
                        ->replaceConfidentialAccess(
                            ConfidentialAccessRule::allow(
                                Subject::group('cn=admins,dc=foo,dc=bar'),
                                'userPassword',
                            ),
                        )
                        ->with(RulePresets::passwordPolicyStateAccess(Subject::group('cn=admins,dc=foo,dc=bar')))
                        // The read deny above still leaves the value guessable through a filter, so pair it with this.
                        ->replaceFilterAccess(
                            FilterAccessRule::deny(
                                Subject::anyone(),
                                'telephoneNumber',
                            ),
                        )
                        // Comes after the filter rules are replaced, or its filter deny would be discarded.
                        ->with(RulePresets::withheldAttributes(
                            Subject::dn('cn=user,dc=foo,dc=bar'),
                            'employeeNumber',
                            'initials',
                        )),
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
