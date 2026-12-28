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

namespace Tests\Integration\FreeDSx\Ldap\Storage;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Server\AccessControl\Policy\BuiltInRules;
use FreeDSx\Ldap\Server\AccessControl\Policy\ReloadableAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Policy\RuleBasedAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicy;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyDecision;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyEvaluator;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\LinkReach\NoLinkReach;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\ReferenceIntegrityInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Import\LdapImporter;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Sync\Provider\Access\CredentialGroups\GroupClosure;
use FreeDSx\Ldap\Sync\Provider\Access\CredentialGroups\GroupClosureInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\ThrowawayMysqlDatabase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Storage\KeyedNamingContexts;

final class CredentialMemberSetsTest extends TestCase
{
    private const BASE = 'dc=example,dc=com';

    private const ACCOUNTS = [
        'direct',
        'nested',
        'tagged',
        'by-oid',
        'odd',
        'allowed',
        'looped',
        'administrator',
        'tagged-administrator',
        'uid-administrator',
        'outsider',
    ];

    private const WIDE = 105;

    private ?ThrowawayMysqlDatabase $mysql = null;

    protected function tearDown(): void
    {
        $this->mysql?->drop();
    }

    #[DataProvider('storesDataProvider')]
    public function test_the_member_sets_decide_every_account_as_its_live_groups_do(string $store): void
    {
        $container = $this->container($store);
        $policy = new CredentialPolicy(
            denyGroups: [$this->group('deny')],
            allowGroups: [$this->group('allow')],
        );
        $expected = [
            'direct' => 'refused:DeniedGroup',
            'nested' => 'refused:DeniedGroup',
            'tagged' => 'refused:DeniedGroup',
            'by-oid' => 'refused:DeniedGroup',
            'odd' => 'refused:NotAllowed',
            'allowed' => 'allowed',
            'looped' => 'allowed',
            'administrator' => 'refused:Administrator',
            'tagged-administrator' => 'refused:Administrator',
            'uid-administrator' => 'refused:NotAllowed',
            'outsider' => 'refused:NotAllowed',
        ];

        self::assertSame(
            [
                $expected,
                $expected,
            ],
            [
                $this->decisions(
                    $container,
                    $policy,
                    false,
                ),
                $this->decisions(
                    $container,
                    $policy,
                    true,
                ),
            ],
        );
    }

    #[DataProvider('storesDataProvider')]
    public function test_the_store_finds_in_one_read_the_groups_and_members_the_searches_find(string $store): void
    {
        $container = $this->container($store);
        $policy = new CredentialPolicy(
            denyGroups: [$this->group('deny')],
            allowGroups: [$this->group('allow'), $this->group('wide')],
        );
        $searched = new GroupClosure(
            $container->get(ReadBackendInterface::class),
            $container->get(ReloadableAccessControl::class),
            $container->get(LinkedAttributes::class),
            $container->get(AttributeTypeSpelling::class),
            $container->get(ReferenceIntegrityInterface::class),
            new NoLinkReach(),
        );
        $read = $container->get(GroupClosureInterface::class);

        self::assertEquals(
            [
                $searched->close(
                    $policy,
                    new Dn(self::BASE),
                    true,
                ),
                $searched->close(
                    $policy,
                    new Dn(self::BASE),
                    false,
                ),
            ],
            [
                $read->close(
                    $policy,
                    new Dn(self::BASE),
                    true,
                ),
                $read->close(
                    $policy,
                    new Dn(self::BASE),
                    false,
                ),
            ],
        );
    }

    /**
     * @return array<string, array{string}>
     */
    public static function storesDataProvider(): array
    {
        return [
            'sqlite' => ['sqlite'],
            'mysql' => ['mysql'],
        ];
    }

    private function container(string $store): Container
    {
        $options = $store === 'mysql'
            ? TestServerOptions::forStorage($this->mysql()->config())
            : TestServerOptions::sqlite();
        $container = KeyedNamingContexts::in(Container::forServer($options));
        $container->get(LdapImporter::class)->importEntries($this->directory());
        // Stored administrator groups hold their members in "member", which never holds the tagged values decided here.
        $administrators = Subject::group(
            'cn=admins,ou=groups,' . self::BASE,
            'uniqueMember',
        );
        $container->get(ReloadableAccessControl::class)->replace(new RuleBasedAccessControl(
            BuiltInRules::all()->replaceAdministrators($administrators),
        ));

        return $container;
    }

    private function mysql(): ThrowawayMysqlDatabase
    {
        $this->mysql ??= ThrowawayMysqlDatabase::create();

        if ($this->mysql === null) {
            self::markTestSkipped('MySQL is not available (set MYSQL_DSN and ensure the server is reachable).');
        }

        return $this->mysql;
    }

    /**
     * @return array<string, string>
     */
    private function decisions(
        Container $container,
        CredentialPolicy $policy,
        bool $bySets,
    ): array {
        $evaluator = $container->get(CredentialPolicyEvaluator::class);
        $backend = $container->get(ReadBackendInterface::class);
        $resolved = $evaluator->resolve(
            $policy,
            new Dn(self::BASE),
        );

        if ($bySets) {
            $resolved = $resolved->withMembers($container->get(GroupClosureInterface::class)->close(
                $policy,
                new Dn(self::BASE),
                true,
            )->members);
        }
        $decisions = [];

        foreach (self::ACCOUNTS as $name) {
            $dn = $this->account($name);
            $entry = $backend->get(
                $dn,
                new EntryProjection(['entryuuid']),
            );
            $decisions[$name] = self::describe($evaluator->decideHeld(
                $dn,
                $resolved,
                $entry?->getUuid(),
            ));
        }

        return $decisions;
    }

    private static function describe(CredentialPolicyDecision $decision): string
    {
        return $decision->isAllowed()
            ? 'allowed'
            : 'refused:' . $decision->reason->name;
    }

    /**
     * @return list<Entry>
     */
    private function directory(): array
    {
        $entries = [
            Entry::fromArray(
                self::BASE,
                ['objectClass' => ['domain'], 'dc' => 'example'],
            ),
            Entry::fromArray(
                'ou=people,' . self::BASE,
                ['objectClass' => 'organizationalUnit', 'ou' => 'people'],
            ),
            Entry::fromArray(
                'ou=groups,' . self::BASE,
                ['objectClass' => 'organizationalUnit', 'ou' => 'groups'],
            ),
        ];

        foreach (self::ACCOUNTS as $name) {
            $entries[] = Entry::fromArray(
                $this->account($name)->toString(),
                ['objectClass' => 'inetOrgPerson', 'cn' => $name, 'sn' => $name, 'userPassword' => 'x'],
            );
        }

        return [
            ...$entries,
            $this->groupEntry(
                'team',
                ['member' => [$this->account('nested')->toString()], 'member;x-site' => $this->tagged()],
            ),
            Entry::fromArray(
                $this->group('odd')->toString(),
                [
                    'objectClass' => ['device', 'extensibleObject'],
                    'cn' => 'odd',
                    'member' => $this->account('odd')->toString(),
                ],
            ),
            Entry::fromArray(
                $this->group('empty')->toString(),
                ['objectClass' => 'groupOfNames', 'cn' => 'empty'],
            ),
            Entry::fromArray(
                $this->group('oid-team')->toString(),
                ['objectClass' => '2.5.6.9', 'cn' => 'oid-team', 'member' => $this->account('by-oid')->toString()],
            ),
            $this->groupEntry(
                'deny',
                [
                    'member' => [
                        $this->account('direct')->toString(),
                        $this->group('team')->toString(),
                        $this->group('odd')->toString(),
                        $this->group('empty')->toString(),
                        $this->group('oid-team')->toString(),
                    ],
                ],
            ),
            $this->groupEntry(
                'loop-a',
                ['member' => [$this->account('looped')->toString(), $this->group('loop-b')->toString()]],
            ),
            $this->groupEntry(
                'loop-b',
                ['member' => [$this->group('loop-a')->toString()]],
            ),
            $this->groupEntry(
                'allow',
                ['member' => [$this->account('allowed')->toString(), $this->group('loop-b')->toString()]],
            ),
            Entry::fromArray(
                $this->group('admins')->toString(),
                [
                    'objectClass' => 'groupOfUniqueNames',
                    'cn' => 'admins',
                    'uniqueMember' => [
                        $this->account('administrator')->toString(),
                        $this->account('uid-administrator')->toString() . "#'0101'B",
                    ],
                    'uniqueMember;x-site' => $this->account('tagged-administrator')->toString(),
                ],
            ),
            ...$this->wide(),
        ];
    }

    /**
     * More groups at one level than one search names, each holding the same account.
     *
     * @return list<Entry>
     */
    private function wide(): array
    {
        $groups = [];
        $names = [];

        for ($i = 0; $i < self::WIDE; $i++) {
            $groups[] = $this->groupEntry(
                'wide-' . $i,
                ['member' => [$this->account('outsider')->toString()]],
            );
            $names[] = $this->group('wide-' . $i)->toString();
        }
        $groups[] = $this->groupEntry(
            'wide',
            ['member' => $names],
        );

        return $groups;
    }

    /**
     * @param array<string, string|list<string>> $attributes
     */
    private function groupEntry(
        string $name,
        array $attributes,
    ): Entry {
        return Entry::fromArray(
            $this->group($name)->toString(),
            [
                'objectClass' => 'groupOfNames',
                'cn' => $name,
                ...$attributes,
            ],
        );
    }

    private function tagged(): string
    {
        return $this->account('tagged')->toString();
    }

    private function account(string $name): Dn
    {
        return new Dn('cn=' . $name . ',ou=people,' . self::BASE);
    }

    private function group(string $name): Dn
    {
        return new Dn('cn=' . $name . ',ou=groups,' . self::BASE);
    }
}
