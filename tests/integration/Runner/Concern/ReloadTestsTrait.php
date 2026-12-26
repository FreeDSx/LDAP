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
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Search\Filters;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\FileFlagConfigReloader;
use Tests\Support\FreeDSx\Ldap\Server\FlagFile;

trait ReloadTestsTrait
{
    public function testAReloadedAccessPolicyReachesASessionAlreadyOpen(): void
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
            $before = $session->read('cn=user,dc=foo,dc=bar');
            $flagFile->write('deny-sn');
            $this->reloadServer();
            $after = $session->read('cn=user,dc=foo,dc=bar');

            self::assertTrue($before?->has('sn'));
            self::assertFalse($after?->has('sn'));
        } finally {
            $flagFile->remove();
        }
    }

    public function testAPagedSearchContinuesUnderTheReloadedAccessPolicy(): void
    {
        $this->requirePosix();
        $flagFile = FlagFile::create();
        $this->createServerProcess(
            'tcp',
            ['--log', '--reload-flag-file=' . $flagFile->path, '--entries=10'],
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

        try {
            $before = $paging->getEntries()->toArray();
            $flagFile->write('deny-sn');
            $this->reloadServer();
            $after = $paging->getEntries()->toArray();

            self::assertSame(
                [5, 5],
                [count($before), count($this->withSn($before))],
            );
            self::assertSame(
                [5, 0],
                [count($after), count($this->withSn($after))],
            );
        } finally {
            $flagFile->remove();
        }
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
