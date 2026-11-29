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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Filter\Evaluation;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\Backend\Storage\Derived\DerivedResolver;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\Evaluation\EntryValueSelector;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\Evaluation\FilterEvaluation;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\Evaluation\FilterPlan;
use FreeDSx\Ldap\ServerOptions;
use Generator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

use function array_values;

final class EntryValueSelectorTest extends TestCase
{
    use ServerContainerTrait;

    private EntryValueSelector $subject;

    private FilterEvaluation $evaluation;

    protected function setUp(): void
    {
        $this->subject = new EntryValueSelector(
            $this->fromContainer(ServerOptions::class)->getSchema(),
            $this->fromContainer(DerivedResolver::class),
        );
        $this->evaluation = new FilterEvaluation(
            new Entry(
                new Dn('cn=Smith\, John+uid=js,ou=people,dc=example,dc=com'),
                new Attribute(
                    'cn',
                    'John Smith',
                ),
                new Attribute(
                    'cn;lang-en',
                    'John',
                ),
                new Attribute(
                    'cn;lang-fr',
                    'Jean',
                ),
                new Attribute(
                    'sn',
                    'Smith',
                ),
                new Attribute(
                    'mail',
                    'js@example.com',
                ),
            ),
            new FilterPlan(),
        );
    }

    #[DataProvider('descriptionProvider')]
    public function test_a_description_selects_the_values_of_its_type_subtypes_and_options(
        string $description,
        string ...$expected,
    ): void {
        self::assertSame(
            $expected,
            $this->subject->select(
                $this->evaluation,
                $description,
            ),
        );
    }

    public static function descriptionProvider(): Generator
    {
        yield 'a type, covering every option variant' => [
            'cn',
            'John Smith',
            'John',
            'Jean',
        ];
        yield 'a type spelled in another case' => [
            'CN',
            'John Smith',
            'John',
            'Jean',
        ];
        yield 'a type named by its oid' => [
            '2.5.4.3',
            'John Smith',
            'John',
            'Jean',
        ];
        yield 'a supertype, covering its subtypes' => [
            'name',
            'John Smith',
            'John',
            'Jean',
            'Smith',
        ];
        yield 'a description with options' => [
            'cn;lang-en',
            'John',
        ];
        yield 'a type the entry lacks' => [
            'telephoneNumber',
        ];
        yield 'a derived attribute' => [
            'entryDN',
            'cn=Smith\, John+uid=js,ou=people,dc=example,dc=com',
        ];
        yield 'a derived attribute named by its oid' => [
            '1.3.6.1.1.20',
            'cn=Smith\, John+uid=js,ou=people,dc=example,dc=com',
        ];
    }

    public function test_all_values_are_every_value_the_entry_stores(): void
    {
        self::assertSame(
            ['John Smith', 'John', 'Jean', 'Smith', 'js@example.com'],
            $this->subject->allValues($this->evaluation),
        );
    }

    #[DataProvider('dnValueProvider')]
    public function test_dn_values_are_the_unescaped_values_of_the_matching_rdn_components(
        ?string $description,
        string ...$expected,
    ): void {
        self::assertSame(
            $expected,
            array_values($this->subject->dnValues(
                $this->evaluation,
                $description,
            )),
        );
    }

    public static function dnValueProvider(): Generator
    {
        yield 'no type' => [
            null,
            'Smith, John',
            'js',
            'people',
            'example',
            'com',
        ];
        yield 'a type in one component of a multi-valued rdn' => [
            'uid',
            'js',
        ];
        yield 'a type spelled in another case' => [
            'CN',
            'Smith, John',
        ];
        yield 'a type no component names' => [
            'sn',
        ];
    }

    protected function makeServerOptions(): ServerOptions
    {
        return TestServerOptions::unvalidated(SchemaResource::Core);
    }
}
