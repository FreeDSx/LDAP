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
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Matching\EqualityComparatorResolver;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Operation\UpdateOperation;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\ChangeRefusedException;
use FreeDSx\Ldap\Server\Backend\Write\Command\UpdateCommand;
use Generator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class UpdateOperationTest extends TestCase
{
    private UpdateOperation $subject;

    private Entry $entry;

    protected function setUp(): void
    {
        $this->subject = new UpdateOperation(
            new EqualityComparatorResolver(SchemaResource::Core->load()),
        );
        $this->entry = new Entry(
            new Dn('cn=alice,dc=example,dc=com'),
            new Attribute('cn', 'alice'),
            new Attribute('mail', 'alice@example.com', 'a@b.com'),
            new Attribute('userPassword', '{SHA}secret'),
        );
    }

    public function test_type_add_appends_value_to_existing_attribute(): void
    {
        $command = new UpdateCommand(
            new Dn('cn=alice,dc=example,dc=com'),
            [new Change(Change::TYPE_ADD, 'mail', 'new@example.com')],
        );

        $result = $this->subject->execute($this->entry, $command);

        $mail = $result->get('mail');
        self::assertNotNull($mail);
        self::assertContains(
            'new@example.com',
            $mail->getValues(),
        );
        self::assertContains(
            'alice@example.com',
            $mail->getValues(),
        );
    }

    public function test_type_add_creates_attribute_when_absent(): void
    {
        $command = new UpdateCommand(
            new Dn('cn=alice,dc=example,dc=com'),
            [new Change(Change::TYPE_ADD, 'telephoneNumber', '+1 555 0100')],
        );

        $result = $this->subject->execute($this->entry, $command);

        self::assertSame(
            ['+1 555 0100'],
            $result->get('telephoneNumber')?->getValues(),
        );
    }

    public function test_type_delete_with_no_values_removes_attribute(): void
    {
        $command = new UpdateCommand(
            new Dn('cn=alice,dc=example,dc=com'),
            [new Change(Change::TYPE_DELETE, 'userPassword')],
        );

        $result = $this->subject->execute($this->entry, $command);

        self::assertNull($result->get('userPassword'));
    }

    public function test_type_delete_with_values_removes_specific_values(): void
    {
        $command = new UpdateCommand(
            new Dn('cn=alice,dc=example,dc=com'),
            [new Change(Change::TYPE_DELETE, 'mail', 'a@b.com')],
        );

        $result = $this->subject->execute($this->entry, $command);

        $mail = $result->get('mail');

        self::assertNotNull($mail);
        self::assertNotContains(
            'a@b.com',
            $mail->getValues(),
        );
        self::assertContains(
            'alice@example.com',
            $mail->getValues(),
        );
    }

    public function test_type_replace_with_no_values_clears_attribute(): void
    {
        $command = new UpdateCommand(
            new Dn('cn=alice,dc=example,dc=com'),
            [new Change(Change::TYPE_REPLACE, 'userPassword')],
        );

        $result = $this->subject->execute($this->entry, $command);

        self::assertNull($result->get('userPassword'));
    }

    public function test_type_replace_sets_attribute_values(): void
    {
        $command = new UpdateCommand(
            new Dn('cn=alice,dc=example,dc=com'),
            [new Change(Change::TYPE_REPLACE, 'userPassword', 'newpassword')],
        );

        $result = $this->subject->execute($this->entry, $command);

        self::assertSame(
            ['newpassword'],
            $result->get('userPassword')?->getValues(),
        );
    }

    public function test_multiple_changes_applied_in_order(): void
    {
        $command = new UpdateCommand(
            new Dn('cn=alice,dc=example,dc=com'),
            [
                new Change(Change::TYPE_REPLACE, 'mail', 'new@example.com'),
                new Change(Change::TYPE_ADD, 'mail', 'alice@example.com'),
            ],
        );

        $result = $this->subject->execute($this->entry, $command);

        $mail = $result->get('mail');

        self::assertNotNull($mail);
        self::assertContains(
            'new@example.com',
            $mail->getValues(),
        );
        self::assertContains(
            'alice@example.com',
            $mail->getValues(),
        );
    }

    public function test_does_not_modify_the_source_entry(): void
    {
        $command = new UpdateCommand(
            new Dn('cn=alice,dc=example,dc=com'),
            [new Change(Change::TYPE_REPLACE, 'userPassword', 'newpassword')],
        );

        $this->subject->execute(
            $this->entry,
            $command,
        );

        self::assertSame(
            ['{SHA}secret'],
            $this->entry->get('userPassword')?->getValues(),
        );
    }

    public function test_type_add_throws_attribute_or_value_exists_for_duplicate_value(): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::ATTRIBUTE_OR_VALUE_EXISTS);

        $this->subject->execute($this->entry, new UpdateCommand(
            new Dn('cn=alice,dc=example,dc=com'),
            [new Change(Change::TYPE_ADD, 'mail', 'alice@example.com')],
        ));
    }

    public function test_type_delete_throws_no_such_attribute_for_missing_attribute(): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::NO_SUCH_ATTRIBUTE);

        $this->subject->execute($this->entry, new UpdateCommand(
            new Dn('cn=alice,dc=example,dc=com'),
            [new Change(Change::TYPE_DELETE, 'telephoneNumber')],
        ));
    }

    public function test_type_delete_throws_no_such_attribute_for_missing_value(): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::NO_SUCH_ATTRIBUTE);

        $this->subject->execute($this->entry, new UpdateCommand(
            new Dn('cn=alice,dc=example,dc=com'),
            [new Change(Change::TYPE_DELETE, 'mail', 'nobody@example.com')],
        ));
    }

    public function test_a_refused_change_names_its_place_in_the_modify_and_keeps_its_answer(): void
    {
        try {
            $this->subject->execute(
                $this->entry,
                new UpdateCommand(
                    new Dn('cn=alice,dc=example,dc=com'),
                    [
                        Change::replace(
                            'cn',
                            'alice',
                        ),
                        Change::delete(
                            'mail',
                            'nobody@example.com',
                        ),
                        Change::delete('telephoneNumber'),
                    ],
                ),
            );
            self::fail('The modify was not refused.');
        } catch (ChangeRefusedException $e) {
            self::assertSame(
                [1, ResultCode::NO_SUCH_ATTRIBUTE],
                [$e->changeKey, $e->getCode()],
            );
            self::assertInstanceOf(
                OperationException::class,
                $e->getPrevious(),
            );
            self::assertSame(
                $e->getPrevious()->getMessage(),
                $e->getMessage(),
            );
        }
    }

    public function test_type_delete_whole_attribute_throws_not_allowed_on_rdn_for_rdn_attribute(): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::NOT_ALLOWED_ON_RDN);

        $this->subject->execute($this->entry, new UpdateCommand(
            new Dn('cn=alice,dc=example,dc=com'),
            [new Change(Change::TYPE_DELETE, 'cn')],
        ));
    }

    public function test_type_delete_specific_value_throws_not_allowed_on_rdn_for_rdn_value(): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::NOT_ALLOWED_ON_RDN);

        $this->subject->execute($this->entry, new UpdateCommand(
            new Dn('cn=alice,dc=example,dc=com'),
            [new Change(Change::TYPE_DELETE, 'cn', 'alice')],
        ));
    }

    public function test_type_delete_specific_value_protects_the_rdn_value_under_an_equivalent_spelling(): void
    {
        $entry = new Entry(
            new Dn('cn=Foo Bar,dc=example,dc=com'),
            new Attribute('cn', 'Foo Bar', 'Alias Name'),
        );

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::NOT_ALLOWED_ON_RDN);

        // caseIgnoreMatch folds the repeated space, so this names the value that gives the entry its DN.
        $this->subject->execute($entry, new UpdateCommand(
            new Dn('cn=Foo Bar,dc=example,dc=com'),
            [new Change(Change::TYPE_DELETE, 'cn', 'Foo  Bar')],
        ));
    }

    public function test_type_delete_specific_value_protects_an_rdn_value_whose_dn_spelling_is_escaped(): void
    {
        $entry = new Entry(
            new Dn('cn=Smith\\, John,dc=example,dc=com'),
            new Attribute('cn', 'Smith, John', 'Johnny'),
        );

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::NOT_ALLOWED_ON_RDN);

        $this->subject->execute($entry, new UpdateCommand(
            new Dn('cn=Smith\\, John,dc=example,dc=com'),
            [new Change(Change::TYPE_DELETE, 'cn', 'Smith, John')],
        ));
    }

    public function test_type_replace_retaining_the_rdn_value_under_an_equivalent_spelling_is_allowed(): void
    {
        $entry = new Entry(
            new Dn('cn=Foo Bar,dc=example,dc=com'),
            new Attribute('cn', 'Foo Bar'),
        );

        $result = $this->subject->execute($entry, new UpdateCommand(
            new Dn('cn=Foo Bar,dc=example,dc=com'),
            [new Change(Change::TYPE_REPLACE, 'cn', 'Foo  Bar', 'Another')],
        ));

        self::assertSame(
            ['Foo  Bar', 'Another'],
            $result->get('cn')?->getValues(),
        );
    }

    public function test_type_delete_specific_value_allows_removing_non_rdn_value_from_rdn_attribute(): void
    {
        $entry = new Entry(
            new Dn('cn=alice,dc=example,dc=com'),
            new Attribute('cn', 'alice', 'alicia'),
        );

        $result = $this->subject->execute($entry, new UpdateCommand(
            new Dn('cn=alice,dc=example,dc=com'),
            [new Change(Change::TYPE_DELETE, 'cn', 'alicia')],
        ));

        $cn = $result->get('cn');

        self::assertNotNull($cn);
        self::assertNotContains(
            'alicia',
            $cn->getValues(),
        );
        self::assertContains(
            'alice',
            $cn->getValues(),
        );
    }

    public function test_type_replace_clear_throws_not_allowed_on_rdn_for_rdn_attribute(): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::NOT_ALLOWED_ON_RDN);

        $this->subject->execute($this->entry, new UpdateCommand(
            new Dn('cn=alice,dc=example,dc=com'),
            [new Change(Change::TYPE_REPLACE, 'cn')],
        ));
    }

    public function test_type_replace_throws_not_allowed_on_rdn_when_new_values_omit_rdn_value(): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::NOT_ALLOWED_ON_RDN);

        $this->subject->execute($this->entry, new UpdateCommand(
            new Dn('cn=alice,dc=example,dc=com'),
            [new Change(Change::TYPE_REPLACE, 'cn', 'alicia')],
        ));
    }

    public function test_type_replace_allows_replacing_rdn_attribute_when_rdn_value_is_retained(): void
    {
        $result = $this->subject->execute($this->entry, new UpdateCommand(
            new Dn('cn=alice,dc=example,dc=com'),
            [new Change(Change::TYPE_REPLACE, 'cn', 'alice', 'alicia')],
        ));

        $cn = $result->get('cn');

        self::assertNotNull($cn);
        self::assertContains(
            'alice',
            $cn->getValues(),
        );
        self::assertContains(
            'alicia',
            $cn->getValues(),
        );
    }

    public function test_type_delete_whole_attribute_throws_not_allowed_on_rdn_for_secondary_rdn_component(): void
    {
        $entry = new Entry(
            new Dn('cn=alice+uid=asmith,dc=example,dc=com'),
            new Attribute('cn', 'alice'),
            new Attribute('uid', 'asmith'),
        );

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::NOT_ALLOWED_ON_RDN);

        $this->subject->execute($entry, new UpdateCommand(
            new Dn('cn=alice+uid=asmith,dc=example,dc=com'),
            [new Change(Change::TYPE_DELETE, 'uid')],
        ));
    }

    public function test_type_delete_specific_value_throws_not_allowed_on_rdn_for_secondary_rdn_value(): void
    {
        $entry = new Entry(
            new Dn('cn=alice+uid=asmith,dc=example,dc=com'),
            new Attribute('cn', 'alice'),
            new Attribute('uid', 'asmith'),
        );

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::NOT_ALLOWED_ON_RDN);

        $this->subject->execute($entry, new UpdateCommand(
            new Dn('cn=alice+uid=asmith,dc=example,dc=com'),
            [new Change(Change::TYPE_DELETE, 'uid', 'asmith')],
        ));
    }

    public function test_type_replace_clear_throws_not_allowed_on_rdn_for_secondary_rdn_component(): void
    {
        $entry = new Entry(
            new Dn('cn=alice+uid=asmith,dc=example,dc=com'),
            new Attribute('cn', 'alice'),
            new Attribute('uid', 'asmith'),
        );

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::NOT_ALLOWED_ON_RDN);

        $this->subject->execute($entry, new UpdateCommand(
            new Dn('cn=alice+uid=asmith,dc=example,dc=com'),
            [new Change(Change::TYPE_REPLACE, 'uid')],
        ));
    }

    public function test_type_replace_throws_not_allowed_on_rdn_when_secondary_rdn_value_omitted(): void
    {
        $entry = new Entry(
            new Dn('cn=alice+uid=asmith,dc=example,dc=com'),
            new Attribute('cn', 'alice'),
            new Attribute('uid', 'asmith'),
        );

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::NOT_ALLOWED_ON_RDN);

        $this->subject->execute($entry, new UpdateCommand(
            new Dn('cn=alice+uid=asmith,dc=example,dc=com'),
            [new Change(Change::TYPE_REPLACE, 'uid', 'different')],
        ));
    }

    public function test_type_add_targets_the_option_subtype_without_touching_the_base_attribute(): void
    {
        $entry = new Entry(
            new Dn('uid=asmith,dc=example,dc=com'),
            new Attribute('uid', 'asmith'),
            new Attribute('cn', 'Alice Smith'),
            new Attribute('cn;lang-en', 'Alice'),
        );

        $result = $this->subject->execute($entry, new UpdateCommand(
            new Dn('uid=asmith,dc=example,dc=com'),
            [new Change(Change::TYPE_ADD, 'cn;lang-en', 'Ally')],
        ));

        self::assertSame(
            ['Alice Smith'],
            $result->get(new Attribute('cn'), true)?->getValues(),
        );
        self::assertSame(
            ['Alice', 'Ally'],
            $result->get(new Attribute('cn;lang-en'), true)?->getValues(),
        );
    }

    public function test_type_add_creates_a_distinct_subtype_when_only_the_base_exists(): void
    {
        $entry = new Entry(
            new Dn('uid=asmith,dc=example,dc=com'),
            new Attribute('uid', 'asmith'),
            new Attribute('cn', 'Alice'),
        );

        $result = $this->subject->execute($entry, new UpdateCommand(
            new Dn('uid=asmith,dc=example,dc=com'),
            [new Change(Change::TYPE_ADD, 'cn;lang-en', 'Ally')],
        ));

        self::assertSame(
            ['Alice'],
            $result->get(new Attribute('cn'), true)?->getValues(),
        );
        self::assertSame(
            ['Ally'],
            $result->get(new Attribute('cn;lang-en'), true)?->getValues(),
        );
    }

    public function test_type_replace_targets_the_option_subtype_only(): void
    {
        $entry = new Entry(
            new Dn('uid=asmith,dc=example,dc=com'),
            new Attribute('uid', 'asmith'),
            new Attribute('cn', 'Alice Smith'),
            new Attribute('cn;lang-en', 'Alice'),
        );

        $result = $this->subject->execute($entry, new UpdateCommand(
            new Dn('uid=asmith,dc=example,dc=com'),
            [new Change(Change::TYPE_REPLACE, 'cn;lang-en', 'Ally')],
        ));

        self::assertSame(
            ['Alice Smith'],
            $result->get(new Attribute('cn'), true)?->getValues(),
        );
        self::assertSame(
            ['Ally'],
            $result->get(new Attribute('cn;lang-en'), true)?->getValues(),
        );
    }

    public function test_type_delete_removes_only_the_option_subtype(): void
    {
        $entry = new Entry(
            new Dn('uid=asmith,dc=example,dc=com'),
            new Attribute('uid', 'asmith'),
            new Attribute('cn', 'Alice Smith'),
            new Attribute('cn;lang-en', 'Alice'),
        );

        $result = $this->subject->execute($entry, new UpdateCommand(
            new Dn('uid=asmith,dc=example,dc=com'),
            [new Change(Change::TYPE_DELETE, 'cn;lang-en')],
        ));

        self::assertSame(
            ['Alice Smith'],
            $result->get(new Attribute('cn'), true)?->getValues(),
        );
        self::assertNull($result->get(new Attribute('cn;lang-en'), true));
    }

    public function test_type_add_with_case_differing_value_throws_attribute_or_value_exists(): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::ATTRIBUTE_OR_VALUE_EXISTS);

        $this->subject->execute($this->entry, new UpdateCommand(
            new Dn('cn=alice,dc=example,dc=com'),
            [new Change(Change::TYPE_ADD, 'mail', 'ALICE@EXAMPLE.COM')],
        ));
    }

    public function test_type_delete_specific_value_succeeds_with_case_differing_value(): void
    {
        $entry = new Entry(
            new Dn('cn=bob,dc=example,dc=com'),
            new Attribute('cn', 'bob'),
            new Attribute('mail', 'Bob@Example.com'),
        );

        $result = $this->subject->execute($entry, new UpdateCommand(
            new Dn('cn=bob,dc=example,dc=com'),
            [new Change(Change::TYPE_DELETE, 'mail', 'bob@example.com')],
        ));

        self::assertNull($result->get('mail')?->firstValue());
    }

    public function test_type_delete_rdn_value_with_case_differing_throws_not_allowed_on_rdn(): void
    {
        $entry = new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute('cn', 'Alice'),
        );

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::NOT_ALLOWED_ON_RDN);

        $this->subject->execute($entry, new UpdateCommand(
            new Dn('cn=Alice,dc=example,dc=com'),
            [new Change(Change::TYPE_DELETE, 'cn', 'alice')],
        ));
    }

    public function test_type_replace_rdn_attribute_with_case_differing_rdn_value_is_allowed(): void
    {
        $entry = new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute('cn', 'Alice'),
        );

        $result = $this->subject->execute($entry, new UpdateCommand(
            new Dn('cn=Alice,dc=example,dc=com'),
            [new Change(Change::TYPE_REPLACE, 'cn', 'alice', 'alicia')],
        ));

        $cn = $result->get('cn');

        self::assertNotNull($cn);
        self::assertContains(
            'alice',
            $cn->getValues(),
        );
        self::assertContains(
            'alicia',
            $cn->getValues(),
        );
    }

    #[DataProvider('changeSequenceProvider')]
    public function test_the_same_changes_apply_again_to_a_fresh_copy_of_the_entry(Change ...$changes): void
    {
        $command = new UpdateCommand(
            new Dn('cn=alice,dc=example,dc=com'),
            $changes,
        );

        $first = $this->subject->execute(
            $this->entry->makeCopy(),
            $command,
        );
        $second = $this->subject->execute(
            $this->entry->makeCopy(),
            $command,
        );

        self::assertEquals(
            $first->toArray(),
            $second->toArray(),
        );
    }

    /**
     * @return Generator<string, list<Change>>
     */
    public static function changeSequenceProvider(): Generator
    {
        yield 'a replace then an add' => [
            Change::replace(
                'mail',
                'x@example.com',
            ),
            Change::add(
                'mail',
                'y@example.com',
            ),
        ];
        yield 'a replace then a delete' => [
            Change::replace(
                'mail',
                'x@example.com',
            ),
            Change::delete(
                'mail',
                'x@example.com',
            ),
        ];
        yield 'two adds to an absent attribute' => [
            Change::add(
                'description',
                'x',
            ),
            Change::add(
                'description',
                'y',
            ),
        ];
        yield 'an add then a delete of an absent attribute' => [
            Change::add(
                'description',
                'x',
            ),
            Change::delete(
                'description',
                'x',
            ),
        ];
    }

    public function test_changes_match_options_regardless_of_case_and_order(): void
    {
        $entry = new Entry(
            new Dn('cn=alice,dc=example,dc=com'),
            new Attribute(
                'cn',
                'alice',
            ),
            new Attribute(
                'description;x-b;x-a',
                'v1',
            ),
        );
        $command = new UpdateCommand(
            new Dn('cn=alice,dc=example,dc=com'),
            [
                Change::add(
                    'DESCRIPTION;X-A;X-B',
                    'v2',
                ),
                Change::delete(
                    'description;x-a;x-b',
                    'v1',
                ),
            ],
        );

        $result = $this->subject->execute(
            $entry,
            $command,
        );

        self::assertSame(
            ['v2'],
            $result->get(
                'description;x-b;x-a',
                true,
            )?->getValues(),
        );
        self::assertSame(
            'description;x-b;x-a',
            $result->get(
                'description;x-a;x-b',
                true,
            )?->getDescription(),
        );
    }
}
