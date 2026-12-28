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

namespace Tests\Unit\FreeDSx\Ldap\Server\System\Resources;

use Exception;
use Fiber;
use FreeDSx\Ldap\Server\System\Php\PhpIni;
use FreeDSx\Ldap\Server\System\Resources\CpuCount;
use FreeDSx\Ldap\Server\System\Resources\MemoryLimit;
use FreeDSx\Ldap\Server\System\Resources\OpenFileLimit;
use FreeDSx\Ldap\Server\System\Resources\SystemResources;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use stdClass;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;
use Tests\Support\FreeDSx\Ldap\RequiresOperatingSystemTrait;
use Tests\Support\FreeDSx\Ldap\Server\System\Resources\AddressSpace;

final class SystemResourcesTest extends TestCase
{
    use RequiresExtensionsTrait;
    use RequiresOperatingSystemTrait;

    private string $affinityFile = '';

    protected function setUp(): void
    {
        $path = tempnam(
            sys_get_temp_dir(),
            'freedsx_cpu_',
        );
        if ($path === false) {
            self::fail('Could not create a temporary file.');
        }
        $this->affinityFile = $path;
    }

    protected function tearDown(): void
    {
        @unlink($this->affinityFile);
        ini_restore('memory_limit');
        ini_restore('zend.exception_ignore_args');
        ini_restore('fiber.stack_size');
    }

    public function test_it_counts_the_cpus_this_process_may_run_on(): void
    {
        $this->allowCpus('0-2');

        self::assertSame(
            3,
            $this->subjectWithCpus()->cpuCount(),
        );
    }

    public function test_it_reads_the_cpu_count_once(): void
    {
        $this->allowCpus('0-2');
        $subject = $this->subjectWithCpus();
        $subject->cpuCount();

        $this->allowCpus('0-5');

        self::assertSame(
            3,
            $subject->cpuCount(),
        );
    }

    public function test_it_gives_the_open_file_limit_it_was_given(): void
    {
        $openFileLimit = new OpenFileLimit(64);

        self::assertSame(
            $openFileLimit,
            (new SystemResources(openFileLimit: $openFileLimit))->openFileLimit(),
        );
    }

    public function test_it_reads_the_open_file_limit_of_this_process_when_none_is_given(): void
    {
        self::assertSame(
            OpenFileLimit::ofThisProcess()->getSoftLimit(),
            (new SystemResources())->openFileLimit()->getSoftLimit(),
        );
    }

    public function test_it_gives_the_memory_limit_it_was_given(): void
    {
        $memoryLimit = new MemoryLimit(1_000_000);

        self::assertSame(
            $memoryLimit,
            (new SystemResources(memoryLimit: $memoryLimit))->memoryLimit(),
        );
    }

    public function test_it_reads_the_memory_limit_of_this_process_when_none_is_given(): void
    {
        self::assertSame(
            MemoryLimit::ofThisProcess()->getBytes(),
            (new SystemResources())->memoryLimit()->getBytes(),
        );
    }

    public function test_limiting_the_memory_applies_the_limit_to_this_process(): void
    {
        $subject = new SystemResources();
        $subject->limitMemory(2_000_000_000);

        self::assertSame(
            [
                '2000000000',
                2_000_000_000,
            ],
            [
                ini_get('memory_limit'),
                $subject->memoryLimit()->getBytes(),
            ],
        );
    }

    public function test_limiting_the_memory_gives_the_limit_in_effect_when_the_one_asked_for_is_refused(): void
    {
        $subject = new SystemResources(memoryLimit: new MemoryLimit(1_000_000));
        $subject->limitMemory(1);

        self::assertSame(
            MemoryLimit::ofThisProcess()->getBytes(),
            $subject->memoryLimit()->getBytes(),
        );
    }

    public function test_limiting_the_stacks_of_fibers_replaces_the_configured_size(): void
    {
        ini_set(
            'fiber.stack_size',
            '1M',
        );
        (new SystemResources())->limitFiberStacks(262_144);

        self::assertSame(
            '262144',
            ini_get('fiber.stack_size'),
        );
    }

    public function test_asking_for_more_memory_leaves_the_stacks_of_fibers_as_they_are(): void
    {
        ini_set(
            'fiber.stack_size',
            '1M',
        );

        self::assertSame(
            [true, '1M'],
            [
                (new SystemResources())->canAllocate(4_194_304),
                ini_get('fiber.stack_size'),
            ],
        );
    }

    public function test_fibers_still_start_after_asking_for_more_memory_without_a_configured_stack(): void
    {
        ini_restore('fiber.stack_size');
        $subject = new SystemResources();
        $subject->canAllocate(4_194_304);
        $fiber = new Fiber(static fn(): string => 'ran');
        $fiber->start();

        self::assertSame(
            'ran',
            $fiber->getReturn(),
        );
    }

    public function test_it_tells_whether_the_system_still_has_the_memory_asked_for(): void
    {
        $this->requireLinux('Only Linux holds a process to a limit of its address space.');
        $this->requirePosix();
        $subject = new SystemResources();

        AddressSpace::leaveOnly(12_582_912);
        try {
            $whileLimited = [
                $subject->canAllocate(8_388_608),
                $subject->canAllocate(16_777_216),
            ];
        } finally {
            AddressSpace::giveBack();
        }

        self::assertSame(
            [[true, false], true],
            [$whileLimited, $subject->canAllocate(16_777_216)],
        );
    }

    public function test_the_system_counts_as_having_the_memory_when_php_does_not_let_it_be_checked(): void
    {
        $ini = $this->createMock(PhpIni::class);
        $ini
            ->method('canSet')
            ->willReturn(false);
        $ini
            ->expects(self::never())
            ->method('set');

        self::assertTrue((new SystemResources(ini: $ini))->canAllocate(PHP_INT_MAX));
    }

    public function test_an_exception_trace_keeps_no_arguments_once_they_are_omitted(): void
    {
        ini_set(
            'zend.exception_ignore_args',
            '0',
        );
        $fail = static fn(string $request): Exception => new Exception('The request failed.');
        $before = $fail('a request')->getTrace()[0]['args'] ?? [];
        (new SystemResources())->omitTraceArguments();

        self::assertSame(
            [
                ['a request'],
                [],
            ],
            [
                $before,
                $fail('a request')->getTrace()[0]['args'] ?? [],
            ],
        );
    }

    #[TestWith(['0', true])]
    #[TestWith(['1', false])]
    public function test_it_tells_whether_exception_traces_hold_the_arguments_of_calls(
        string $ignoreArgs,
        bool $expected,
    ): void {
        ini_set(
            'zend.exception_ignore_args',
            $ignoreArgs,
        );

        self::assertSame(
            $expected,
            (new SystemResources())->hasTraceArguments(),
        );
    }

    public function test_the_memory_headroom_is_the_limit_less_what_the_process_held_once_ready(): void
    {
        $subject = new SystemResources(memoryLimit: new MemoryLimit(134_217_728));
        $subject->recordBaseline(20_000_000);

        self::assertSame(
            114_217_728,
            $subject->memoryHeadroom(),
        );
    }

    public function test_the_memory_headroom_is_the_whole_limit_before_a_baseline_is_recorded(): void
    {
        self::assertSame(
            134_217_728,
            (new SystemResources(memoryLimit: new MemoryLimit(134_217_728)))->memoryHeadroom(),
        );
    }

    public function test_it_tells_whether_the_memory_limit_still_leaves_the_bytes_asked_for(): void
    {
        $subject = new SystemResources(memoryLimit: new MemoryLimit(memory_get_usage() + 20_000_000));

        self::assertSame(
            [true, false],
            [
                $subject->hasUnusedMemory(18_000_000),
                $subject->hasUnusedMemory(22_000_000),
            ],
        );
    }

    public function test_any_memory_is_unused_without_a_memory_limit(): void
    {
        self::assertTrue((new SystemResources(memoryLimit: new MemoryLimit(null)))->hasUnusedMemory(PHP_INT_MAX));
    }

    public function test_there_is_no_memory_headroom_without_a_memory_limit(): void
    {
        $subject = new SystemResources(memoryLimit: new MemoryLimit(null));
        $subject->recordBaseline(20_000_000);

        self::assertNull($subject->memoryHeadroom());
    }

    public function test_the_baseline_defaults_to_what_the_process_has_taken_from_the_system(): void
    {
        $subject = new SystemResources();
        $subject->recordBaseline();

        self::assertSame(
            memory_get_usage(true),
            $subject->baseline(),
        );
    }

    public function test_macos_does_not_spread_connections_across_the_processes_sharing_a_port(): void
    {
        self::assertFalse((new SystemResources(osFamily: 'Darwin'))->spreadsSharedPortConnections());
    }

    public function test_freebsd_does_not_spread_connections_across_the_processes_sharing_a_port(): void
    {
        self::assertFalse((new SystemResources(osFamily: 'BSD'))->spreadsSharedPortConnections());
    }

    public function test_linux_spreads_connections_across_the_processes_sharing_a_port(): void
    {
        self::assertTrue((new SystemResources(osFamily: 'Linux'))->spreadsSharedPortConnections());
    }

    public function test_it_reclaims_memory_held_only_by_reference_cycles(): void
    {
        $cycle = new stdClass();
        $cycle->self = $cycle;
        unset($cycle);

        self::assertGreaterThanOrEqual(
            1,
            (new SystemResources())->reclaimMemory(),
        );
    }

    private function allowCpus(string $list): void
    {
        file_put_contents(
            $this->affinityFile,
            "Cpus_allowed_list:\t{$list}\n",
        );
    }

    private function subjectWithCpus(): SystemResources
    {
        return new SystemResources(new CpuCount(
            $this->affinityFile,
            '/nonexistent/cpu.max',
        ));
    }
}
