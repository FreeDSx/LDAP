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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Auth\NameResolver;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\AttributeSearchBindNameResolver;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\BindNameResolverInterface;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\ThrowawaySqliteDatabase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;
use Tests\Support\FreeDSx\Ldap\Storage\KeyedNamingContexts;

final class AttributeSearchBindNameResolverTest extends TestCase
{
    private const ALICE_DN = 'uid=alice,dc=foo,dc=bar';

    private ThrowawaySqliteDatabase $database;

    protected function setUp(): void
    {
        $this->database = ThrowawaySqliteDatabase::create();
    }

    protected function tearDown(): void
    {
        $this->database->drop();
    }

    #[DataProvider('spellingProvider')]
    public function test_a_name_is_found_however_the_attribute_and_the_base_are_spelled(
        string $baseDn,
        string $attribute,
    ): void {
        $options = TestServerOptions::forStorage($this->database->config())
            ->setIdentityResolver(new AttributeSearchBindNameResolver(
                $baseDn,
                $attribute,
            ));
        $container = KeyedNamingContexts::in(Container::forServer($options));
        $this->seed($container->get(WriteEntryInterface::class));

        $found = $container->get(BindNameResolverInterface::class)->resolve(
            'alice@example.com',
            $container->get(ReadBackendInterface::class),
        );

        self::assertSame(
            self::ALICE_DN,
            $found?->getDn()->toString(),
        );
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function spellingProvider(): iterable
    {
        yield 'primary names' => [
            'dc=foo,dc=bar',
            'mail',
        ];
        yield 'an alias from the root' => [
            '',
            'rfc822Mailbox',
        ];
        yield 'an alias in the base' => [
            'domainComponent=foo,domainComponent=bar',
            'mail',
        ];
        yield 'OIDs' => [
            '0.9.2342.19200300.100.1.25=foo,0.9.2342.19200300.100.1.25=bar',
            '0.9.2342.19200300.100.1.3',
        ];
    }

    private function seed(WriteEntryInterface $storage): void
    {
        $entries = EntryFixture::allWithUuid(
            Entry::fromArray(
                'dc=foo,dc=bar',
                ['dc' => ['foo']],
            ),
            Entry::fromArray(
                self::ALICE_DN,
                [
                    'uid' => ['alice'],
                    'mail' => ['alice@example.com'],
                ],
            ),
        );

        foreach ($entries as $entry) {
            $storage->store($entry);
        }
    }
}
