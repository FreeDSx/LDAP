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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\Operation;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Operation\IndexedEntryAttributes;
use LogicException;
use PHPUnit\Framework\TestCase;

final class IndexedEntryAttributesTest extends TestCase
{
    private Attribute $mail;

    private Attribute $sn;

    private IndexedEntryAttributes $subject;

    protected function setUp(): void
    {
        $this->mail = new Attribute(
            'mail',
            'a@example.com',
            'b@example.com',
        );
        $this->sn = new Attribute(
            'sn',
            'Smith',
        );
        $this->subject = IndexedEntryAttributes::fromEntry(new Entry(
            new Dn('cn=Smith\\, John+uid=jsmith,dc=example,dc=com'),
            new Attribute(
                'cn',
                'Smith, John',
            ),
            $this->mail,
            $this->sn,
        ));
    }

    public function test_matches_options_regardless_of_case_or_order(): void
    {
        $subject = IndexedEntryAttributes::fromEntry(new Entry(
            new Dn('cn=alice,dc=example,dc=com'),
            new Attribute(
                'description;B;a',
                'first',
            ),
        ));

        self::assertSame(
            ['first'],
            $subject->get(new Attribute('DESCRIPTION;a;b'))?->getValues(),
        );
    }

    public function test_an_empty_option_matches_the_plain_name(): void
    {
        self::assertSame(
            ['Smith'],
            $this->subject->get(new Attribute('SN;'))?->getValues(),
        );
    }

    public function test_a_description_with_options_does_not_match_the_plain_name(): void
    {
        self::assertNull($this->subject->get(new Attribute('sn;lang-en')));
    }

    public function test_removing_a_duplicate_description_promotes_the_next_one_held(): void
    {
        $subject = IndexedEntryAttributes::fromEntry(new Entry(
            new Dn('cn=alice,dc=example,dc=com'),
            new Attribute(
                'description',
                'first',
            ),
            new Attribute(
                'DESCRIPTION',
                'second',
            ),
        ));

        $subject->remove(new Attribute('description'));

        self::assertSame(
            ['second'],
            $subject->get(new Attribute('description'))?->getValues(),
        );
    }

    public function test_adding_values_leaves_the_original_attribute_untouched(): void
    {
        $this->subject->addValues(
            new Attribute('sn'),
            ['Jones'],
        );

        self::assertSame(
            ['Smith'],
            $this->sn->getValues(),
        );
    }

    public function test_removing_values_leaves_the_original_attribute_untouched(): void
    {
        $this->subject->removeValues(
            new Attribute('mail'),
            ['a@example.com'],
        );

        self::assertSame(
            ['a@example.com', 'b@example.com'],
            $this->mail->getValues(),
        );
    }

    public function test_replacing_leaves_the_original_attribute_untouched(): void
    {
        $this->subject->replace(new Attribute(
            'sn',
            'Jones',
        ));

        self::assertSame(
            ['Smith'],
            $this->sn->getValues(),
        );
    }

    public function test_the_built_entry_holds_copies_of_untouched_attributes(): void
    {
        $this->subject->toEntry()
            ->get('sn')
            ?->add('Jones');

        self::assertSame(
            ['Smith'],
            $this->sn->getValues(),
        );
    }

    public function test_the_built_entry_keeps_a_replaced_attribute_in_place(): void
    {
        $this->subject->replace(new Attribute(
            'cn',
            'Smith, John',
            'Johnny',
        ));

        self::assertSame(
            ['cn', 'mail', 'sn'],
            array_map(
                static fn(Attribute $attribute): string => $attribute->getName(),
                $this->subject->toEntry()->getAttributes(),
            ),
        );
    }

    public function test_changing_values_of_an_attribute_the_entry_lacks_is_refused(): void
    {
        $this->expectException(LogicException::class);

        $this->subject->addValues(
            new Attribute('description'),
            ['x'],
        );
    }

    public function test_finds_a_secondary_rdn_component_regardless_of_case(): void
    {
        self::assertTrue($this->subject->hasRdnAttribute('UID'));
    }

    public function test_the_rdn_value_is_unescaped(): void
    {
        self::assertSame(
            'Smith, John',
            $this->subject->rdnValueOf('CN'),
        );
    }
}
