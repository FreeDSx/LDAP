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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Access;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\AddRequest;
use FreeDSx\Ldap\Operation\Request\DeleteRequest;
use FreeDSx\Ldap\Operation\Request\ModifyRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessScope;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessSubjectKind;
use FreeDSx\Ldap\Server\Config\Stored\Access\StoredAccessRule;

/**
 * What may be written to the entries holding the access rules every server shares.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class AccessRuleRegistrations
{
    /**
     * @param ?Schema $schema What each attribute a rule names must be defined in, or null to accept any name.
     */
    public function __construct(private ?Schema $schema = null) {}

    /**
     * Whether the request adds, changes or removes an access rule.
     */
    public function permits(RequestInterface $request): bool
    {
        return match (true) {
            $request instanceof AddRequest => AccessRuleEntry::isRule($request->getEntry()->getDn()),
            $request instanceof ModifyRequest,
            $request instanceof DeleteRequest => AccessRuleEntry::isRule($request->getDn()),
            default => false,
        };
    }

    /**
     * Refuses an entry that would be stored as an access rule without being one the server can hold to.
     *
     * @throws OperationException
     */
    public function assertValid(Entry $entry): void
    {
        if (!AccessRuleEntry::isRule($entry->getDn())) {
            return;
        }

        try {
            $this->assertNamesDefined(AccessRuleEntry::read($entry));
        } catch (InvalidArgumentException $e) {
            throw new OperationException(
                $e->getMessage(),
                ResultCode::CONSTRAINT_VIOLATION,
                $e,
            );
        }
    }

    /**
     * @throws InvalidArgumentException
     */
    private function assertNamesDefined(StoredAccessRule $rule): void
    {
        $names = $rule->scope instanceof AccessScope
            ? $rule->scope->namedAttributes()
            : [];

        foreach ($rule->subjects as $subject) {
            if ($subject->getKind() === AccessSubjectKind::Group) {
                $names[] = $subject->getMemberAttribute();
            }
        }

        // A misspelled attribute would leave a deny protecting nothing.
        foreach ($names as $name) {
            if ($this->schema !== null && $this->schema->getAttributeType($name) === null) {
                throw new InvalidArgumentException('The schema does not define an attribute the access rule names.');
            }
        }
    }
}
