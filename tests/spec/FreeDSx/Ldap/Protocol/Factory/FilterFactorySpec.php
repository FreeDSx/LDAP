<?php

/**
 * This file is part of the FreeDSx LDAP package.
 *
 * (c) Chad Sikorra <Chad.Sikorra@gmail.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace spec\FreeDSx\Ldap\Protocol\Factory;

use FreeDSx\Asn1\Type\AbstractType;
use FreeDSx\Ldap\Exception\ProtocolException;
use FreeDSx\Ldap\Protocol\Factory\FilterFactory;
use FreeDSx\Ldap\Protocol\LdapEncoder;
use FreeDSx\Ldap\Search\Filter\EqualityFilter;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Search\Filters;
use PhpSpec\ObjectBehavior;

class FilterFactorySpec extends ObjectBehavior
{
    public function it_is_initializable()
    {
        $this->shouldHaveType(FilterFactory::class);
    }

    public function it_should_check_if_a_mapping_exists()
    {
        $this::has(0)->shouldBeEqualTo(true);
        $this::has(99)->shouldBeEqualTo(false);
    }

    public function it_should_set_a_mapping()
    {
        $this::set(99, EqualityFilter::class);

        $this::has(99)->shouldBeEqualTo(true);
    }

    public function it_should_get_a_mapping()
    {
        $this::get((new EqualityFilter('foo', 'bar'))->toAsn1())->shouldBeLike(new EqualityFilter('foo', 'bar'));
    }

    public function it_should_get_a_filter_nested_to_the_max_depth()
    {
        foreach (['and', 'or', 'not'] as $type) {
            $filter = $this->nestedFilter(
                $type,
                FilterFactory::MAX_NESTING_DEPTH
            );

            $this::get($this->receivedAsn1($filter))->shouldBeLike($filter);
        }
    }

    public function it_should_not_get_a_filter_nested_past_the_max_depth()
    {
        foreach (['and', 'or', 'not'] as $type) {
            $filter = $this->nestedFilter(
                $type,
                FilterFactory::MAX_NESTING_DEPTH + 1
            );

            $this->shouldThrow(new ProtocolException('The filter is nested more than 30 levels deep.'))
                ->during(
                    'get',
                    [$this->receivedAsn1($filter)]
                );
        }
    }

    public function it_should_still_get_a_filter_after_refusing_one_nested_too_deeply()
    {
        $tooDeep = $this->nestedFilter(
            'not',
            FilterFactory::MAX_NESTING_DEPTH + 1
        );
        $allowed = $this->nestedFilter(
            'not',
            FilterFactory::MAX_NESTING_DEPTH
        );
        $this->shouldThrow(ProtocolException::class)->during(
            'get',
            [$this->receivedAsn1($tooDeep)]
        );

        $this::get($this->receivedAsn1($allowed))->shouldBeLike($allowed);
    }

    public function it_should_not_count_filters_next_to_each_other_as_nested()
    {
        $filter = Filters::and(...array_fill(
            0,
            FilterFactory::MAX_NESTING_DEPTH * 2,
            Filters::not(Filters::present('foo'))
        ));

        $this::get($this->receivedAsn1($filter))->shouldBeLike($filter);
    }

    private function nestedFilter(
        string $type,
        int $depth
    ): FilterInterface {
        $filter = Filters::equal(
            'foo',
            'bar'
        );
        for ($i = 0; $i < $depth; $i++) {
            $filter = Filters::$type($filter);
        }

        return $filter;
    }

    private function receivedAsn1(FilterInterface $filter): AbstractType
    {
        $encoder = new LdapEncoder();

        return $encoder->decode($encoder->encode($filter->toAsn1()));
    }
}
