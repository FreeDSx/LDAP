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

namespace Tests\Integration\FreeDSx\Ldap\Runner\Concern;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\AccessRuleEntry;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\AccessRuleFixture;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\FileFlagConfigReloader;
use Tests\Support\FreeDSx\Ldap\Server\FlagFile;

use function array_filter;
use function count;
use function microtime;
use function usleep;

trait ReloadTestsTrait
{
    public function testAReloadKeepsTheStoredAccessRulesOnASessionAlreadyOpen(): void
    {
        $this->requirePosix();
        $flagFile = FlagFile::create();
        $this->createServerProcess(
            'tcp',
            ['--log', '--manager', '--reload-flag-file=' . $flagFile->path],
        );
        $session = $this->buildClient('tcp');
        $session->bind(
            'cn=user,dc=foo,dc=bar',
            '12345',
        );

        try {
            $before = $this->seesItsSn($session);
            $this->denySn();
            $denied = $this->becomesTrue(fn(): bool => !$this->seesItsSn($session));
            $flagFile->write('reloaded');
            $this->reloadServer();
            // The rule change reloads the server too, and the output of both is the same.
            $reloaded = $this->becomesTrue(
                fn(): bool => $this->advertisedAltServer() === FileFlagConfigReloader::ALT_SERVER,
            );

            self::assertSame(
                [true, true, true, false],
                [
                    $before,
                    $denied,
                    $reloaded,
                    $this->seesItsSn($session),
                ],
            );
        } finally {
            $flagFile->remove();
        }
    }

    public function testAPagedSearchContinuesUnderAChangedAccessPolicy(): void
    {
        $this->createServerProcess(
            'tcp',
            ['--manager', '--entries=10'],
        );
        $session = $this->buildClient('tcp');
        $session->bind(
            'cn=user,dc=foo,dc=bar',
            '12345',
        );
        $paging = $session->paging(
            Operations::search(Filters::startsWith('cn', 'entry-'))->base('dc=foo,dc=bar'),
            5,
        );

        $before = $paging->getEntries()->toArray();
        $this->denySn();
        self::assertTrue($this->becomesTrue(fn(): bool => !$this->seesItsSn($session)));
        $after = $paging->getEntries()->toArray();

        self::assertSame(
            [5, 5],
            [count($before), count($this->withSn($before))],
        );
        self::assertSame(
            [5, 0],
            [count($after), count($this->withSn($after))],
        );
    }

    public function testAnAttributeTypeAReloadAddsIsStoredAndFoundBySearch(): void
    {
        $this->requirePosix();
        $flagFile = FlagFile::create();
        $this->createServerProcess(
            'tcp',
            ['--log', '--reload-flag-file=' . $flagFile->path],
        );
        $session = $this->buildClient('tcp');
        $session->bind(
            'cn=user,dc=foo,dc=bar',
            '12345',
        );

        try {
            $flagFile->write('add-attribute');
            $this->reloadServer();
            $admin = $this->buildClient('tcp');
            $admin->bind(
                'cn=admin,dc=foo,dc=bar',
                '12345',
            );
            $admin->create(Entry::fromArray(
                'cn=reloaded,dc=foo,dc=bar',
                [
                    'objectClass' => ['top', 'person', 'extensibleObject'],
                    'cn' => 'reloaded',
                    'sn' => 'Reloaded',
                    FileFlagConfigReloader::ADDED_ATTRIBUTE => 'Blue',
                ],
            ));

            self::assertSame(
                ['cn=reloaded,dc=foo,dc=bar'],
                array_map(
                    static fn(Entry $entry): string => $entry->getDn()->toString(),
                    $admin->search(Operations::search(Filters::equal(
                        FileFlagConfigReloader::ADDED_ATTRIBUTE,
                        'blue',
                    ))->base('dc=foo,dc=bar'))->toArray(),
                ),
            );
        } finally {
            $flagFile->remove();
        }
    }

    private function denySn(): void
    {
        $this->asManager(static fn(LdapClient $manager) => $manager->create(AccessRuleFixture::deny(
            'no surnames',
            [
                AccessRuleEntry::RIGHT => ['read'],
                AccessRuleEntry::ATTRIBUTE => ['sn'],
            ],
        )));
    }

    private function seesItsSn(LdapClient $session): bool
    {
        return $session->readOrFail('cn=user,dc=foo,dc=bar')->has('sn');
    }

    /**
     * @param callable(): bool $condition
     */
    private function becomesTrue(callable $condition): bool
    {
        $deadline = microtime(true) + 15.0;

        while (!$condition()) {
            if (microtime(true) >= $deadline) {
                return false;
            }

            usleep(100_000);
        }

        return true;
    }

    /**
     * @param Entry[] $entries
     * @return Entry[]
     */
    private function withSn(array $entries): array
    {
        return array_filter(
            $entries,
            static fn(Entry $entry): bool => $entry->has('sn'),
        );
    }
}
