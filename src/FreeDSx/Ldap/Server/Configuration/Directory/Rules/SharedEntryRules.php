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
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeRegistrations;
use FreeDSx\Ldap\Server\Configuration\Directory\Policy\PolicyRegistrations;

/**
 * What the manager may write to the entries of cn=shared that come and go: the nodes and the password policies.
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
    ) {}

    /**
     * Whether the request writes a node or a policy.
     *
     * @throws OperationException when it would write one in a way that is never allowed
     */
    public function permits(RequestInterface $request): bool
    {
        return $this->nodes->permits($request)
            || $this->policies->permits($request);
    }

    /**
     * Refuses an entry that would be stored as a node or a policy without being a usable one.
     *
     * @throws OperationException
     */
    public function assertValid(Entry $entry): void
    {
        $this->nodes->assertValid($entry);
        $this->policies->assertValid($entry);
    }
}
