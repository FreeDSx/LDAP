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

namespace FreeDSx\Ldap\Server\AccessControl\Subject;

use Closure;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Config\Replication\NodeId;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;

/**
 * Factory for common subject matchers.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class Subject
{
    private function __construct() {}

    /**
     * Matches any identity but a registered node, authenticated or anonymous.
     */
    public static function anyone(): SubjectMatcherInterface
    {
        return new AnySubjectMatcher();
    }

    /**
     * Matches unauthenticated (anonymous) identities only.
     */
    public static function anonymous(): SubjectMatcherInterface
    {
        return new AnonymousSubjectMatcher();
    }

    /**
     * Matches any successfully authenticated identity but a registered node.
     */
    public static function authenticated(): SubjectMatcherInterface
    {
        return new AuthenticatedSubjectMatcher();
    }

    /**
     * Matches the administrators the directory stores in cn=access,cn=shared.
     */
    public static function administrators(): SubjectMatcherInterface
    {
        return new AdministratorsSubjectMatcher();
    }

    /**
     * Matches when the bound DN equals the target entry DN (case-insensitive).
     */
    public static function self(): SubjectMatcherInterface
    {
        return new SelfSubjectMatcher();
    }

    /**
     * Matches a specific bound DN (case-insensitive).
     *
     * @throws InvalidArgumentException when the DN is a registered node's, which only node() and replicaNodes() match
     */
    public static function dn(string $dn): SubjectMatcherInterface
    {
        self::assertNotNodes($dn);

        return new DnSubjectMatcher($dn);
    }

    /**
     * Matches when the bound DN is within a given subtree (case-insensitive).
     *
     * @throws InvalidArgumentException when the subtree holds registered nodes, which only node() and replicaNodes() match
     */
    public static function dnSubtree(string $dn): SubjectMatcherInterface
    {
        self::assertNotNodes($dn);

        return new DnSubtreeSubjectMatcher($dn);
    }

    /**
     * Matches any registered read-only node bound as itself.
     */
    public static function replicaNodes(): SubjectMatcherInterface
    {
        return new ReplicaNodeSubjectMatcher();
    }

    /**
     * Matches the registered node with the given id (case-insensitive), bound as itself.
     *
     * @throws InvalidArgumentException
     */
    public static function node(string $id): SubjectMatcherInterface
    {
        return new NodeSubjectMatcher(new NodeId($id));
    }

    /**
     * Matches when the bound DN is a member of the given LDAP group entry, directly or through a group nested in it.
     *
     * The backend is injected by the framework at server-start time.
     *
     * @param int $cacheTtl Seconds a membership read is reused for, which is also how long dropping a member may take
     *                      to bite; zero reads the group entry every time.
     */
    public static function group(
        string $groupDn,
        string $memberAttribute = 'member',
        int $cacheTtl = 5,
    ): SubjectMatcherInterface {
        return new GroupSubjectMatcher(
            $groupDn,
            $memberAttribute,
            $cacheTtl,
        );
    }

    /**
     * Delegates subject matching to a user-supplied closure.
     *
     * @param Closure(mixed, mixed): bool $callback
     */
    public static function callback(Closure $callback): SubjectMatcherInterface
    {
        return new CallbackSubjectMatcher($callback);
    }

    /**
     * Nodes are the only identities beneath the shared configuration, and a deny naming one this way would never apply.
     *
     * @throws InvalidArgumentException
     */
    private static function assertNotNodes(string $dn): void
    {
        if (!ConfigDn::Shared->contains(new Dn($dn))) {
            return;
        }

        throw new InvalidArgumentException(
            'A DN beneath cn=shared matches no identity. Match registered nodes with Subject::node() or Subject::replicaNodes().',
        );
    }
}
