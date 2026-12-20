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

namespace Tests\Integration\FreeDSx\Ldap\Sync;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicy;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyDecision;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyEvaluator;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Import\LdapImporter;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Sync\Provider\Access\CredentialGroups\GroupClosureInterface;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Storage\KeyedNamingContexts;

final class CredentialMemberSetsTest extends TestCase
{
    private const BASE = 'dc=example,dc=com';

    private const ACCOUNTS = [
        'direct',
        'nested',
        'tagged',
        'odd',
        'allowed',
        'looped',
        'administrator',
        'tagged-administrator',
        'uid-administrator',
        'outsider',
    ];

    public function test_the_member_sets_decide_every_account_as_its_live_groups_do(): void
    {
        $container = KeyedNamingContexts::in(Container::forServer(
            TestServerOptions::sqlite()->setAdministrators(Subject::group(
                'cn=admins,ou=groups,' . self::BASE,
                'uniqueMember',
            )),
        ));
        $container->get(LdapImporter::class)->importEntries($this->directory());
        $policy = new CredentialPolicy(
            denyGroups: [$this->group('deny')],
            allowGroups: [$this->group('allow')],
        );
        $expected = [
            'direct' => 'refused:DeniedGroup',
            'nested' => 'refused:DeniedGroup',
            'tagged' => 'refused:DeniedGroup',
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
            $this->groupEntry(
                'deny',
                [
                    'member' => [
                        $this->account('direct')->toString(),
                        $this->group('team')->toString(),
                        $this->group('odd')->toString(),
                        $this->group('empty')->toString(),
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
        ];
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
