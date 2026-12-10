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

namespace FreeDSx\Ldap\Server\Backend\Storage\Filter;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Search\Filter\EqualityFilter;

/**
 * Answers a Compare assertion against an entry already read, through the same evaluation a filter would get.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class CompareEvaluator
{
    public function __construct(
        private FilterEvaluatorInterface $filterEvaluator,
        private LinkedLeafWitness $linkedLeaves,
    ) {}

    /**
     * @param array<string, true> $withheld Lowercased linked types left unwitnessed on the entry.
     *
     * @throws OperationException
     */
    public function matches(
        Entry $entry,
        EqualityFilter $filter,
        array $withheld = [],
    ): bool {
        // RFC 4511 4.10: only compareTrue and compareFalse may report a match, so Undefined needs its own code.
        $this->assertComparable($filter);

        return $this->filterEvaluator->evaluate(
            $this->linkedLeaves->witness(
                $entry,
                $filter,
                $withheld,
            ),
            $filter,
        );
    }

    /**
     * @throws OperationException
     */
    private function assertComparable(EqualityFilter $filter): void
    {
        $cause = $this->filterEvaluator->undefinedCause($filter);
        if ($cause === null) {
            return;
        }

        throw match ($cause) {
            UndefinedCause::UnrecognizedAttributeType => new OperationException(
                sprintf(
                    'Undefined attribute type: "%s".',
                    $filter->getAttribute(),
                ),
                ResultCode::UNDEFINED_ATTRIBUTE_TYPE,
            ),
            UndefinedCause::InvalidAssertionValue => new OperationException(
                sprintf(
                    'The assertion value is not valid for attribute "%s".',
                    $filter->getAttribute(),
                ),
                ResultCode::INVALID_ATTRIBUTE_SYNTAX,
            ),
        };
    }
}
