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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex;

use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\SubstringIndexSelection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\TrigramSubstringIndex;
use PHPUnit\Framework\TestCase;

final class SubstringIndexSelectionTest extends TestCase
{
    public function test_a_switch_is_refused_until_it_is_allowed(): void
    {
        $subject = new SubstringIndexSelection();
        $before = $subject->allowsSwitch();

        $subject->allowSwitch();

        self::assertSame(
            [false, true],
            [
                $before,
                $subject->allowsSwitch(),
            ],
        );
    }

    public function test_the_selected_index_is_the_one_chosen(): void
    {
        $subject = new SubstringIndexSelection();
        $index = new TrigramSubstringIndex();

        $subject->select($index);

        self::assertSame(
            $index,
            $subject->index(),
        );
    }

    public function test_reading_the_index_before_one_is_chosen_is_refused(): void
    {
        $subject = new SubstringIndexSelection();

        self::assertFalse($subject->isSelected());
        $this->expectException(RuntimeException::class);

        $subject->index();
    }
}
