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

namespace Tests\Integration\FreeDSx\Ldap\Search;

use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Search\Vlv;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;

/**
 * The client's VLV helper browsing a list the server serves (draft-ietf-ldapext-ldapv3-vlv-09).
 */
final class VlvTest extends ServerTestCase
{
    private const PEOPLE = 500;

    private SearchRequest $search;

    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();

        if (!extension_loaded('pcntl')) {
            return;
        }

        static::initSharedServer(
            'ldap-backend-storage',
            'tcp',
            [
                '--seed-profile=person',
                '--seed-entries=' . self::PEOPLE,
            ],
        );
    }

    public static function tearDownAfterClass(): void
    {
        parent::tearDownAfterClass();
        static::tearDownSharedServer();
    }

    public function setUp(): void
    {
        $this->setServerMode('ldap-backend-storage');

        parent::setUp();

        $this->authenticateUser();
        $this->search = Operations::search(
            Filters::and(
                Filters::equal(
                    'objectClass',
                    'inetOrgPerson',
                ),
                Filters::startsWith(
                    'cn',
                    'seed-',
                ),
            ),
            'sn',
            'givenName',
        )
            ->base('ou=people,dc=foo,dc=bar')
            ->useSubtreeScope();
    }

    public function test_the_helper_moves_through_the_list_by_position(): void
    {
        $vlv = new Vlv(
            $this->ldapClient(),
            $this->search,
            'sn',
        );
        $windows = [];

        $windows[] = $this->windowOf($vlv);
        $windows[] = $this->windowOf($vlv->moveForward(100));
        $windows[] = $this->windowOf($vlv->moveTo(300));
        $windows[] = $this->windowOf($vlv->moveBackward(100));
        $windows[] = $this->windowOf($vlv->moveTo(self::PEOPLE));

        self::assertSame(
            [
                [101, 1, self::PEOPLE, true, false],
                [101, 101, self::PEOPLE, false, false],
                [101, 300, self::PEOPLE, false, false],
                [101, 200, self::PEOPLE, false, false],
                [1, self::PEOPLE, self::PEOPLE, false, true],
            ],
            $windows,
        );
    }

    public function test_the_helper_moves_through_the_list_by_percentage(): void
    {
        $vlv = (new Vlv(
            $this->ldapClient(),
            $this->search,
            'sn',
        ))
            ->asPercentage()
            ->beforePosition(100);
        $windows = [];

        $windows[] = $this->windowOf($vlv->moveTo(50));
        $windows[] = $this->windowOf($vlv->moveForward(25));
        $windows[] = $this->windowOf($vlv->moveBackward(50));
        $position = $vlv->position();
        $windows[] = $this->windowOf($vlv->moveTo(100));
        $windows[] = $this->windowOf($vlv->moveTo(1));

        self::assertSame(
            [
                [201, 250, self::PEOPLE, false, false],
                [201, 375, self::PEOPLE, false, false],
                [201, 125, self::PEOPLE, false, false],
                [101, self::PEOPLE, self::PEOPLE, false, true],
                [105, 5, self::PEOPLE, true, false],
            ],
            $windows,
        );
        self::assertSame(
            25,
            $position,
        );
    }

    public function test_a_typedown_targets_the_first_entry_at_or_past_the_value(): void
    {
        $vlv = (new Vlv(
            $this->ldapClient(),
            $this->search,
            'sn',
        ))
            ->afterPosition(4)
            ->startAtValue('M');

        $target = $vlv->getEntries()->first();
        $position = (int) $vlv->listOffset();
        $previous = (new Vlv(
            $this->ldapClient(),
            $this->search,
            'sn',
            after: 0,
        ))
            ->startAt($position - 1)
            ->getEntries()
            ->first();

        self::assertSame(
            [
                'Moreno',
                'Lambert',
            ],
            [
                $target?->get('sn')?->firstValue(),
                $previous?->get('sn')?->firstValue(),
            ],
        );
    }

    /**
     * The window's size, its target's position and the list's size, then whether it sits at either end.
     *
     * @return array{int, ?int, ?int, bool, bool}
     */
    private function windowOf(Vlv $vlv): array
    {
        $entries = $vlv->getEntries();

        return [
            $entries->count(),
            $vlv->listOffset(),
            $vlv->listSize(),
            $vlv->isAtStartOfList(),
            $vlv->isAtEndOfList(),
        ];
    }
}
