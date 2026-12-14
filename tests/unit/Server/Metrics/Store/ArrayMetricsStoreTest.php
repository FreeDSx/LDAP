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

namespace Tests\Unit\FreeDSx\Ldap\Server\Metrics\Store;

use FreeDSx\Ldap\Server\Metrics\Store\ArrayMetricsStore;
use PHPUnit\Framework\TestCase;

final class ArrayMetricsStoreTest extends TestCase
{
    private ArrayMetricsStore $subject;

    protected function setUp(): void
    {
        $this->subject = new ArrayMetricsStore();
    }

    public function test_a_missing_value_reads_as_zero(): void
    {
        self::assertSame(
            0,
            $this->subject->get('missing'),
        );
    }

    public function test_adding_starts_a_value_at_zero_and_sums(): void
    {
        $this->subject->add(
            'count',
            2,
        );
        $this->subject->add(
            'count',
            -3,
        );

        self::assertSame(
            -1,
            $this->subject->get('count'),
        );
    }

    public function test_setting_replaces_the_value(): void
    {
        $this->subject->add(
            'count',
            5,
        );
        $this->subject->set(
            'count',
            1,
        );

        self::assertSame(
            1,
            $this->subject->get('count'),
        );
    }

    public function test_it_lists_and_removes_values(): void
    {
        $this->subject->set(
            'one',
            1,
        );
        $this->subject->set(
            'two',
            2,
        );

        $this->subject->remove('one');

        self::assertSame(
            ['two' => 2],
            $this->subject->rows(),
        );
    }
}
