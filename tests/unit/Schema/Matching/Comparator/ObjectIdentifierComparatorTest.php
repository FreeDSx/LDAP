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

namespace Tests\Unit\FreeDSx\Ldap\Schema\Matching\Comparator;

use FreeDSx\Ldap\Schema\Matching\Comparator\ObjectIdentifierComparator;
use FreeDSx\Ldap\Schema\Matching\SubstringAssertion;
use FreeDSx\Ldap\Schema\SchemaResource;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Schema\PreparedParityTrait;

final class ObjectIdentifierComparatorTest extends TestCase
{
    use PreparedParityTrait;

    private ObjectIdentifierComparator $subject;

    protected function setUp(): void
    {
        $this->subject = new ObjectIdentifierComparator(SchemaResource::Core->load());
    }

    public function test_a_prepared_name_the_schema_defines_answers_as_comparing_each_value_would(): void
    {
        self::assertPreparedAgrees(
            $this->subject,
            'person',
            '2.5.6.6',
            'PERSON',
            'top',
            'unknownClass',
            'person ',
        );
    }

    public function test_a_prepared_name_the_schema_does_not_define_answers_as_comparing_each_value_would(): void
    {
        self::assertPreparedAgrees(
            $this->subject,
            'unknownClass',
            'UNKNOWNCLASS',
            'unknownclass ',
            'person',
            '2.5.6.6',
            '1.2.3.4',
        );
    }

    public function test_a_prepared_substring_answers_as_matching_each_value_would(): void
    {
        self::assertPreparedSubstringAgrees(
            $this->subject,
            new SubstringAssertion(initial: 'PER'),
            'person',
            'top',
        );
    }
}
