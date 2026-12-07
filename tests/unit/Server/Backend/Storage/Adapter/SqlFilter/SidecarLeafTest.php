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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SidecarLeaf;
use PHPUnit\Framework\TestCase;

final class SidecarLeafTest extends TestCase
{
    private SidecarLeaf $subject;

    protected function setUp(): void
    {
        $this->subject = new SidecarLeaf(
            "s.attr_name_lower = 'cn' AND s.value_lower = ?",
            ['smith'],
        );
    }

    public function test_its_rows_span_every_naming_context_when_none_is_given(): void
    {
        $rows = $this->subject->rows();

        self::assertSame(
            [
                "SELECT 1 FROM entry_attribute_values s WHERE s.attr_name_lower = 'cn' AND s.value_lower = ?",
                ['smith'],
            ],
            [
                $rows->select,
                $rows->params,
            ],
        );
    }

    public function test_its_rows_within_a_naming_context_bind_the_context_last(): void
    {
        $rows = $this->subject->rows(7);

        self::assertSame(
            [
                "SELECT 1 FROM entry_attribute_values s WHERE s.attr_name_lower = 'cn' AND s.value_lower = ? AND s.naming_context_id = ?",
                [
                    'smith',
                    7,
                ],
            ],
            [
                $rows->select,
                $rows->params,
            ],
        );
    }
}
