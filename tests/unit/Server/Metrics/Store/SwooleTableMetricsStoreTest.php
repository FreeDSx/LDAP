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

use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Metrics\Observation\ConnectionObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\OperationObservation;
use FreeDSx\Ldap\Server\Metrics\Recorder\StoredMetricsRecorder;
use FreeDSx\Ldap\Server\Metrics\Store\SwooleTableMetricsStore;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;

use function str_repeat;

final class SwooleTableMetricsStoreTest extends TestCase
{
    use RequiresExtensionsTrait;

    private SwooleTableMetricsStore $subject;

    protected function setUp(): void
    {
        $this->requireSwoole();

        $this->subject = new SwooleTableMetricsStore(1024);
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

    public function test_a_key_longer_than_the_table_holds_is_stored_under_its_first_63_characters(): void
    {
        $key = str_repeat(
            'k',
            100,
        );

        $this->subject->add(
            $key,
            3,
        );

        self::assertSame(
            3,
            $this->subject->get($key),
        );
        $stored = str_repeat(
            'k',
            63,
        );
        self::assertSame(
            [$stored => 3],
            $this->subject->rows(),
        );
    }

    public function test_two_recorders_on_one_table_report_combined_totals(): void
    {
        $workerOne = new StoredMetricsRecorder($this->subject);
        $workerTwo = new StoredMetricsRecorder($this->subject);

        foreach ([$workerOne, $workerTwo] as $worker) {
            $worker->record(ConnectionObservation::Opened);
            $worker->record(new OperationObservation(
                OperationType::Search,
                true,
                0.1,
                ResultCode::SUCCESS,
            ));
        }

        $snapshot = $workerOne->snapshot();

        self::assertSame(
            [2, ['search' => 2]],
            [
                $snapshot->connections->total,
                $snapshot->operations->counts,
            ],
        );
    }
}
