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

namespace Tests\Unit\FreeDSx\Ldap\Server\System\Php;

use Fiber;
use FreeDSx\Ldap\Server\System\Php\PhpIni;
use FreeDSx\Ldap\Server\System\Php\PhpRuntime;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class PhpIniTest extends TestCase
{
    private const ANY_TEXT = 'error_prepend_string';

    private PhpIni $subject;

    protected function setUp(): void
    {
        $this->subject = new PhpIni();
    }

    protected function tearDown(): void
    {
        ini_restore(self::ANY_TEXT);
        ini_restore('memory_limit');
    }

    public function test_a_setting_reads_back_as_it_was_set(): void
    {
        self::assertSame(
            [true, 'a value'],
            [
                $this->subject->set(
                    self::ANY_TEXT,
                    'a value',
                ),
                $this->subject->get(self::ANY_TEXT),
            ],
        );
    }

    #[TestWith(['no.such.setting'])]
    #[TestWith([self::ANY_TEXT])]
    public function test_a_setting_without_a_value_is_empty_and_off(string $name): void
    {
        $this->subject->set(
            self::ANY_TEXT,
            '',
        );

        self::assertSame(
            ['', null, false],
            [
                $this->subject->get($name),
                $this->subject->getBytes($name),
                $this->subject->isEnabled($name),
            ],
        );
    }

    #[TestWith(['128M', 134_217_728])]
    #[TestWith(['4096', 4_096])]
    #[TestWith(['-1', -1])]
    public function test_it_reads_a_size_in_bytes(
        string $size,
        int $bytes,
    ): void {
        $this->subject->set(
            self::ANY_TEXT,
            $size,
        );

        self::assertSame(
            $bytes,
            $this->subject->getBytes(self::ANY_TEXT),
        );
    }

    #[TestWith(['1', true])]
    #[TestWith(['On', true])]
    #[TestWith(['0', false])]
    #[TestWith(['Off', false])]
    public function test_it_tells_whether_a_setting_is_enabled(
        string $value,
        bool $isEnabled,
    ): void {
        $this->subject->set(
            self::ANY_TEXT,
            $value,
        );

        self::assertSame(
            $isEnabled,
            $this->subject->isEnabled(self::ANY_TEXT),
        );
    }

    public function test_it_enables_a_setting(): void
    {
        $this->subject->set(
            self::ANY_TEXT,
            '0',
        );

        self::assertSame(
            [true, true],
            [
                $this->subject->enable(self::ANY_TEXT),
                $this->subject->isEnabled(self::ANY_TEXT),
            ],
        );
    }

    public function test_a_setting_changed_for_some_work_is_put_back_after_it(): void
    {
        $this->subject->set(
            self::ANY_TEXT,
            'before',
        );

        self::assertSame(
            ['during', 'before'],
            [
                $this->subject->with(
                    self::ANY_TEXT,
                    'during',
                    fn(): string => $this->subject->get(self::ANY_TEXT),
                ),
                $this->subject->get(self::ANY_TEXT),
            ],
        );
    }

    public function test_a_setting_changed_for_some_work_is_put_back_when_the_work_fails(): void
    {
        $this->subject->set(
            self::ANY_TEXT,
            'before',
        );
        $this->expectException(RuntimeException::class);

        try {
            $this->subject->with(
                self::ANY_TEXT,
                'during',
                fn() => throw new RuntimeException('The work failed.'),
            );
        } finally {
            self::assertSame(
                'before',
                $this->subject->get(self::ANY_TEXT),
            );
        }
    }

    public function test_a_setting_changed_for_work_that_overlaps_is_put_back_after_the_last_of_it(): void
    {
        $this->subject->set(
            self::ANY_TEXT,
            'before',
        );
        $first = $this->pausedWorkWith('first');
        $second = $this->pausedWorkWith('second');

        $first->resume();
        $whileTheSecondRuns = $this->subject->get(self::ANY_TEXT);
        $second->resume();

        self::assertSame(
            ['second', 'before'],
            [
                $whileTheSecondRuns,
                $this->subject->get(self::ANY_TEXT),
            ],
        );
    }

    public function test_a_setting_changed_inside_other_work_goes_back_to_the_value_of_that_work(): void
    {
        self::assertSame(
            'outer',
            $this->subject->with(
                self::ANY_TEXT,
                'outer',
                function (): string {
                    $this->subject->with(
                        self::ANY_TEXT,
                        'inner',
                        static fn(): null => null,
                    );

                    return $this->subject->get(self::ANY_TEXT);
                },
            ),
        );
    }

    public function test_the_work_runs_when_php_refuses_the_setting(): void
    {
        self::assertSame(
            'done',
            $this->subject->with(
                'no.such.setting',
                '1',
                fn(): string => 'done',
            ),
        );
    }

    public function test_a_value_that_php_refuses_changes_nothing(): void
    {
        $limit = ini_get('memory_limit');

        self::assertSame(
            [false, $limit],
            [
                $this->subject->set(
                    'memory_limit',
                    '1',
                ),
                $this->subject->get('memory_limit'),
            ],
        );
    }

    public function test_nothing_can_be_set_once_the_configuration_disables_it(): void
    {
        $runtime = $this->createMock(PhpRuntime::class);
        $runtime
            ->method('hasFunction')
            ->with('ini_set')
            ->willReturn(false);
        $subject = new PhpIni($runtime);
        $before = $subject->get(self::ANY_TEXT);

        self::assertSame(
            [false, false, $before],
            [
                $subject->canSet(),
                $subject->set(
                    self::ANY_TEXT,
                    'a value',
                ),
                $subject->get(self::ANY_TEXT),
            ],
        );
    }

    /**
     * @return Fiber<mixed, mixed, mixed, mixed>
     */
    private function pausedWorkWith(string $value): Fiber
    {
        $work = new Fiber(function () use ($value): void {
            $this->subject->with(
                self::ANY_TEXT,
                $value,
                static fn(): mixed => Fiber::suspend(),
            );
        });
        $work->start();

        return $work;
    }
}
