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

namespace Tests\Unit\FreeDSx\Ldap\Server\System\Files;

use FreeDSx\Ldap\Server\System\Files\TemporaryLines;
use PHPUnit\Framework\TestCase;

final class TemporaryLinesTest extends TestCase
{
    private TemporaryLines $subject;

    protected function setUp(): void
    {
        $this->subject = TemporaryLines::create();
    }

    public function test_lines_that_outgrow_memory_are_read_back_as_they_were_appended(): void
    {
        $lines = [
            str_repeat(
                'a',
                3_000_000,
            ),
            '',
            'b',
        ];
        array_walk(
            $lines,
            fn(string $line) => $this->subject->append($line),
        );

        self::assertSame(
            $lines,
            iterator_to_array($this->subject->read()),
        );
    }
}
