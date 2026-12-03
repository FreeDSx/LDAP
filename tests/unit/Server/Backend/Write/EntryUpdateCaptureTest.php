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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Write;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\Write\EntryUpdateCapture;
use PHPUnit\Framework\TestCase;

final class EntryUpdateCaptureTest extends TestCase
{
    private const DN = 'cn=foo,dc=example,dc=com';

    private EntryUpdateCapture $subject;

    protected function setUp(): void
    {
        $this->subject = new EntryUpdateCapture(
            'description',
            'seeAlso',
        );
    }

    public function test_it_keeps_the_chosen_attributes_as_found_and_as_stored(): void
    {
        $this->subject->found(Entry::fromArray(
            self::DN,
            [
                'cn' => ['foo'],
                'description' => ['found'],
            ],
        ));
        $this->subject->stored(Entry::fromArray(
            self::DN,
            [
                'cn' => ['foo'],
                'description' => ['stored'],
                'seeAlso' => ['cn=bar,dc=example,dc=com'],
            ],
        ));

        self::assertSame(
            ['description' => ['found']],
            $this->subject->before()?->toArray(),
        );
        self::assertSame(
            [
                'description' => ['stored'],
                'seeAlso' => ['cn=bar,dc=example,dc=com'],
            ],
            $this->subject->after()?->toArray(),
        );
        self::assertTrue($this->subject->isStored());
    }

    public function test_it_keeps_only_the_untagged_attribute(): void
    {
        $entry = Entry::fromArray(
            self::DN,
            [
                'description;lang-en' => ['tagged'],
                'description' => ['untagged'],
            ],
        );

        $this->subject->found($entry);
        $this->subject->stored($entry);

        self::assertSame(
            ['description' => ['untagged']],
            $this->subject->after()?->toArray(),
        );
    }

    public function test_what_it_found_is_not_changed_by_a_later_change_to_the_entry(): void
    {
        $entry = Entry::fromArray(
            self::DN,
            ['description' => ['found']],
        );

        $this->subject->found($entry);
        $entry->add(
            'description',
            'added',
        );
        $this->subject->stored($entry);

        self::assertSame(
            ['description' => ['found']],
            $this->subject->before()?->toArray(),
        );
    }

    public function test_it_holds_nothing_until_an_attempt_stores(): void
    {
        $this->subject->found(Entry::fromArray(
            self::DN,
            ['description' => ['found']],
        ));

        self::assertFalse($this->subject->isStored());
        self::assertNull($this->subject->before());
        self::assertNull($this->subject->after());
    }

    public function test_a_cleared_capture_holds_nothing(): void
    {
        $entry = Entry::fromArray(
            self::DN,
            ['description' => ['found']],
        );
        $this->subject->found($entry);
        $this->subject->stored($entry);

        $this->subject->clear();

        self::assertFalse($this->subject->isStored());
        self::assertNull($this->subject->before());
        self::assertNull($this->subject->after());
    }
}
