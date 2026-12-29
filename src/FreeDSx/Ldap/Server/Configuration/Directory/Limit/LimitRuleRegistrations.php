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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Limit;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\AddRequest;
use FreeDSx\Ldap\Operation\Request\DeleteRequest;
use FreeDSx\Ldap\Operation\Request\ModifyRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\Configuration\Directory\StoredRule\RuleAttributes;

/**
 * What may be written to the entries holding the search limit rules every server shares.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class LimitRuleRegistrations
{
    /**
     * @param ?Schema $schema What each attribute a rule names must be defined in, or null to accept any name.
     */
    public function __construct(private ?Schema $schema = null) {}

    /**
     * Whether the request adds, changes or removes a search limit rule.
     */
    public function permits(RequestInterface $request): bool
    {
        return match (true) {
            $request instanceof AddRequest => LimitRuleEntry::isRule($request->getEntry()->getDn()),
            $request instanceof ModifyRequest,
            $request instanceof DeleteRequest => LimitRuleEntry::isRule($request->getDn()),
            default => false,
        };
    }

    /**
     * Refuses an entry that would be stored as a search limit rule without being one the server can hold to.
     *
     * @throws OperationException
     */
    public function assertValid(Entry $entry): void
    {
        if (!LimitRuleEntry::isRule($entry->getDn())) {
            return;
        }

        try {
            $rule = LimitRuleEntry::read($entry);

            if ($this->schema !== null) {
                RuleAttributes::assertNamesDefined(
                    $this->schema,
                    $rule->subjects,
                );
            }
        } catch (InvalidArgumentException $e) {
            throw new OperationException(
                $e->getMessage(),
                ResultCode::CONSTRAINT_VIOLATION,
                $e,
            );
        }
    }
}
