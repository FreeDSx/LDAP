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

use FreeDSx\Ldap\Server\System\Php\PhpIni;
use FreeDSx\Ldap\Server\System\Php\PhpRuntime;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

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
}
