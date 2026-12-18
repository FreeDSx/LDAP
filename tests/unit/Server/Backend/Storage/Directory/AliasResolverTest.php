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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Directory;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Directory\AliasResolver;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class AliasResolverTest extends TestCase
{
    private const BASE = 'dc=example,dc=com';

    public function test_a_name_that_is_no_alias_resolves_to_nothing(): void
    {
        $subject = $this->resolverFor([$this->target()]);

        self::assertNull($subject->resolve(new Dn('cn=target,' . self::BASE)));
    }

    public function test_an_absent_name_resolves_to_nothing(): void
    {
        $subject = $this->resolverFor([$this->target()]);

        self::assertNull($subject->resolve(new Dn('cn=nothere,' . self::BASE)));
    }

    public function test_an_alias_resolves_to_the_entry_it_names(): void
    {
        $subject = $this->resolverFor([
            $this->target(),
            $this->alias('ptr', 'cn=target,' . self::BASE),
        ]);

        self::assertSame(
            'cn=target,' . self::BASE,
            $subject->resolve(new Dn('cn=ptr,' . self::BASE))?->getDn()->toString(),
        );
    }

    public function test_an_alias_naming_another_alias_resolves_to_the_end_of_the_chain(): void
    {
        $subject = $this->resolverFor([
            $this->target(),
            $this->alias('one', 'cn=two,' . self::BASE),
            $this->alias('two', 'cn=target,' . self::BASE),
        ]);

        self::assertSame(
            'cn=target,' . self::BASE,
            $subject->resolve(new Dn('cn=one,' . self::BASE))?->getDn()->toString(),
        );
    }

    public function test_following_an_alias_already_read_reads_each_hop_with_the_projection_given(): void
    {
        $projection = new EntryProjection([
            'objectclass',
            'aliasedobjectname',
        ]);
        $target = $this->target();
        $storage = $this->createMock(ReadEntryInterface::class);
        $storage
            ->expects(self::once())
            ->method('find')
            ->with(
                self::anything(),
                self::identicalTo($projection),
            )
            ->willReturn($target);

        self::assertSame(
            $target,
            (new AliasResolver($storage))->follow(
                $this->alias(
                    'ptr',
                    'cn=target,' . self::BASE,
                ),
                $projection,
            ),
        );
    }

    public function test_following_an_entry_that_is_no_alias_stays_on_it(): void
    {
        $subject = $this->resolverFor([]);
        $target = $this->target();

        self::assertSame(
            $target,
            $subject->follow($target),
        );
    }

    public function test_an_alias_naming_a_missing_entry_is_an_alias_problem_matching_the_alias(): void
    {
        $subject = $this->resolverFor([$this->alias('ptr', 'cn=gone,' . self::BASE)]);

        $this->assertAliasProblemMatching(
            $subject,
            'ptr',
            ['cn=ptr,' . self::BASE],
        );
    }

    public function test_a_chain_ending_at_a_dangling_alias_matches_the_last_alias_used(): void
    {
        $subject = $this->resolverFor([
            $this->alias('one', 'cn=two,' . self::BASE),
            $this->alias('two', 'cn=gone,' . self::BASE),
        ]);

        $this->assertAliasProblemMatching(
            $subject,
            'one',
            ['cn=two,' . self::BASE],
        );
    }

    public function test_an_alias_loop_is_an_alias_problem_matching_an_alias_in_the_loop(): void
    {
        $subject = $this->resolverFor([
            $this->alias('one', 'cn=two,' . self::BASE),
            $this->alias('two', 'cn=one,' . self::BASE),
        ]);

        $this->assertAliasProblemMatching(
            $subject,
            'one',
            [
                'cn=one,' . self::BASE,
                'cn=two,' . self::BASE,
            ],
        );
    }

    public function test_an_alias_carrying_no_aliased_object_name_is_an_alias_problem_matching_the_alias(): void
    {
        $subject = $this->resolverFor([Entry::fromArray('cn=ptr,' . self::BASE, [
            'objectClass' => ['top', 'alias', 'extensibleObject'],
            'cn' => 'ptr',
        ])]);

        $this->assertAliasProblemMatching(
            $subject,
            'ptr',
            ['cn=ptr,' . self::BASE],
        );
    }

    public function test_an_alias_naming_something_that_is_not_a_dn_is_an_alias_problem_matching_the_alias(): void
    {
        $subject = $this->resolverFor([$this->alias('ptr', 'not a dn')]);

        $this->assertAliasProblemMatching(
            $subject,
            'ptr',
            ['cn=ptr,' . self::BASE],
        );
    }

    public function test_it_recognizes_an_alias_by_its_object_class_whatever_the_case(): void
    {
        $subject = $this->resolverFor([]);

        self::assertTrue($subject->isAlias(Entry::fromArray('cn=ptr,' . self::BASE, [
            'objectClass' => ['top', 'ALIAS'],
        ])));
        self::assertFalse($subject->isAlias(Entry::fromArray('cn=plain,' . self::BASE, [
            'objectClass' => ['top', 'person'],
        ])));
    }

    /**
     * @param list<string> $matchedDns
     */
    private function assertAliasProblemMatching(
        AliasResolver $subject,
        string $name,
        array $matchedDns,
    ): void {
        try {
            $subject->resolve(new Dn("cn=$name," . self::BASE));
            self::fail('Expected an alias problem.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::ALIAS_PROBLEM,
                $e->getCode(),
            );
            self::assertContains(
                $e->getMatchedDn()?->toString(),
                $matchedDns,
            );
        }
    }

    /**
     * @param list<Entry> $entries
     */
    private function resolverFor(array $entries): AliasResolver
    {
        return new AliasResolver(EntryFixture::inMemoryStorage(
            Entry::fromArray(self::BASE, ['objectClass' => ['top', 'domain'], 'dc' => 'example']),
            ...$entries,
        ));
    }

    private function target(): Entry
    {
        return Entry::fromArray('cn=target,' . self::BASE, [
            'objectClass' => ['top', 'person'],
            'cn' => 'target',
            'sn' => 'Target',
        ]);
    }

    private function alias(
        string $name,
        string $target,
    ): Entry {
        return Entry::fromArray("cn=$name," . self::BASE, [
            'objectClass' => ['top', 'alias', 'extensibleObject'],
            'cn' => $name,
            'aliasedObjectName' => $target,
        ]);
    }
}
