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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Write\Schema;

use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Backend\Write\Schema\EntrySizeLimit;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Token\AnonToken;
use FreeDSx\Ldap\Server\Token\SystemToken;
use PHPUnit\Framework\TestCase;

use function array_map;
use function range;
use function str_repeat;

final class EntrySizeLimitTest extends TestCase
{
    private EntrySizeLimit $subject;

    protected function setUp(): void
    {
        $this->subject = $this->limitOf(1000);
    }

    public function test_the_size_counts_each_attribute_and_value_with_its_overhead(): void
    {
        self::assertSame(
            strlen('objectClass') + strlen('top') + strlen('description;lang-en') + 3 + 4
                + 2 * EntrySizeLimit::ATTRIBUTE_OVERHEAD_BYTES
                + 3 * EntrySizeLimit::VALUE_OVERHEAD_BYTES,
            $this->subject->sizeOf(new Entry(
                new Dn('cn=size,dc=example,dc=com'),
                new Attribute(
                    'objectClass',
                    'top',
                ),
                new Attribute(
                    'description;lang-en',
                    'abc',
                    'defg',
                ),
            )),
        );
    }

    public function test_the_size_leaves_out_values_held_apart_as_links(): void
    {
        self::assertSame(
            strlen('cn') + strlen('Team')
                + EntrySizeLimit::ATTRIBUTE_OVERHEAD_BYTES
                + EntrySizeLimit::VALUE_OVERHEAD_BYTES,
            $this->subject->sizeOf(new Entry(
                new Dn('cn=Team,dc=example,dc=com'),
                new Attribute(
                    'cn',
                    'Team',
                ),
                new Attribute(
                    'member',
                    'cn=user1,dc=example,dc=com',
                    'cn=user2,dc=example,dc=com',
                ),
            )),
        );
    }

    public function test_a_write_leaving_the_entry_at_the_limit_passes(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertWithin(
            0,
            $this->entryOf(1000),
            $this->clientContext(),
        );
    }

    public function test_a_write_leaving_the_entry_beyond_the_limit_is_refused(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::ADMIN_LIMIT_EXCEEDED);
        $this->expectExceptionMessage('The entry would hold 1001 bytes, which is beyond the limit of 1000.');

        $this->subject->assertWithin(
            900,
            $this->entryOf(1001),
            $this->clientContext(),
        );
    }

    public function test_a_write_shrinking_an_entry_already_beyond_the_limit_passes(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertWithin(
            5000,
            $this->entryOf(4000),
            $this->clientContext(),
        );
    }

    public function test_a_write_growing_an_entry_already_beyond_the_limit_is_refused(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::ADMIN_LIMIT_EXCEEDED);

        $this->subject->assertWithin(
            4000,
            $this->entryOf(4001),
            $this->clientContext(),
        );
    }

    public function test_a_system_write_is_held_to_the_limit(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::ADMIN_LIMIT_EXCEEDED);

        $this->subject->assertWithin(
            0,
            $this->entryOf(1001),
            WriteContext::system(
                new SystemToken(),
                new ControlBag(),
            ),
        );
    }

    public function test_a_bookkeeping_write_is_not_held_to_the_limit(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertWithin(
            1000,
            $this->entryOf(1030),
            WriteContext::bookkeeping(
                new SystemToken(),
                new ControlBag(),
            ),
        );
    }

    public function test_many_tiny_values_count_toward_the_limit_by_their_overhead(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::ADMIN_LIMIT_EXCEEDED);

        $this->subject->assertWithin(
            0,
            new Entry(
                new Dn('cn=size,dc=example,dc=com'),
                new Attribute(
                    'description',
                    ...array_map(
                        'strval',
                        range(
                            1,
                            8,
                        ),
                    ),
                ),
            ),
            $this->clientContext(),
        );
    }

    public function test_many_small_attributes_count_toward_the_limit_by_their_overhead(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::ADMIN_LIMIT_EXCEEDED);

        $this->subject->assertWithin(
            0,
            new Entry(
                new Dn('cn=size,dc=example,dc=com'),
                new Attribute(
                    'l;a',
                    'v',
                ),
                new Attribute(
                    'l;b',
                    'v',
                ),
            ),
            $this->clientContext(),
        );
    }

    public function test_a_zero_limit_lifts_the_cap(): void
    {
        $this->expectNotToPerformAssertions();

        $this->limitOf(0)->assertWithin(
            0,
            $this->entryOf(100_000),
            $this->clientContext(),
        );
    }

    private function limitOf(int $maxBytes): EntrySizeLimit
    {
        return new EntrySizeLimit(
            new LinkedAttributes(SchemaResource::Core->load()),
            $maxBytes,
        );
    }

    /**
     * An entry of exactly the given size, held in one description value.
     */
    private function entryOf(int $size): Entry
    {
        return new Entry(
            new Dn('cn=size,dc=example,dc=com'),
            new Attribute(
                'description',
                str_repeat(
                    'x',
                    $size - strlen('description') - EntrySizeLimit::ATTRIBUTE_OVERHEAD_BYTES
                        - EntrySizeLimit::VALUE_OVERHEAD_BYTES,
                ),
            ),
        );
    }

    private function clientContext(): WriteContext
    {
        return new WriteContext(
            new AnonToken(),
            new ControlBag(),
        );
    }
}
