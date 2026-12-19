import { useEffect } from 'react';
import { useLocation } from 'react-router-dom';
import { usePublicCas } from '../hooks/usePublicCas';
import { ownerName, tabTitle } from '../pages/publicCa';

/**
 * Sets the browser tab title per route, mounted once inside the Router: the page's heading,
 * followed by whose CA this is once the CA list says (see `tabTitle`).
 */
const TitleManager: React.FC = () => {
    const { pathname } = useLocation();
    const { cas } = usePublicCas();
    const owner = ownerName(cas);
    useEffect(() => {
        document.title = tabTitle(pathname, owner);
    }, [pathname, owner]);
    return null;
};

export default TitleManager;
