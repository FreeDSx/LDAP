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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Rules;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\AccessRuleRegistrations;
use FreeDSx\Ldap\Server\Configuration\Directory\Limit\LimitRuleRegistrations;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeRegistrations;
use FreeDSx\Ldap\Server\Configuration\Directory\Policy\PolicyRegistrations;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaRegistrations;

/**
 * What the manager may write to the entries of cn=shared that come and go: nodes, password policies, rules and schemas.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SharedEntryRules
{
    public function __construct(
        private NodeRegistrations $nodes = new NodeRegistrations(),
        private PolicyRegistrations $policies = new PolicyRegistrations(),
        private AccessRuleRegistrations $accessRules = new AccessRuleRegistrations(),
        private LimitRuleRegistrations $limitRules = new LimitRuleRegistrations(),
        private SchemaRegistrations $schemas = new SchemaRegistrations(),
    ) {}

    /**
     * Whether the request writes a node, a password policy, a rule or a schema.
     *
     * @throws OperationException when it would write one in a way that is never allowed
     */
    public function permits(RequestInterface $request): bool
    {
        return $this->nodes->permits($request)
            || $this->policies->permits($request)
            || $this->accessRules->permits($request)
            || $this->limitRules->permits($request)
            || $this->schemas->permits($request);
    }

    /**
     * Refuses an entry stored as a node, a password policy or a rule that the server could not use.
     *
     * @throws OperationException
     */
    public function assertValid(Entry $entry): void
    {
        $this->nodes->assertValid($entry);
        $this->policies->assertValid($entry);
        $this->accessRules->assertValid($entry);
        $this->limitRules->assertValid($entry);
    }
}
